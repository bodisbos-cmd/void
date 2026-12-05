from __future__ import annotations
import asyncio, base64, hashlib, hmac, io, json, logging, os, secrets, shutil, socket, sqlite3, time, uuid
import subprocess  # nosec B404
import re
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone, timedelta
from html import escape as html_escape
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit
import qrcode
from qrcode.image.svg import SvgPathImage
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from itsdangerous import BadSignature
from starlette.background import BackgroundTask
from starlette.datastructures import MutableHeaders
from starlette.middleware.sessions import SessionMiddleware
try:
    from app.location import lookup_server_location
except ModuleNotFoundError as import_error:
    if import_error.name != "app":
        raise
    import importlib.util
    _location_spec=importlib.util.spec_from_file_location("void_location",Path(__file__).with_name("location.py"))
    if _location_spec is None or _location_spec.loader is None:
        raise RuntimeError("Could not load server location helper")
    _location_module=importlib.util.module_from_spec(_location_spec)
    _location_spec.loader.exec_module(_location_module)
    lookup_server_location=_location_module.lookup_server_location

APP_NAME="Void"
# Server country is resolved from the server public egress IP (cached locally). No subscriber IP is used.
ABYSS_LOCATION_FLAG=os.getenv("ABYSS_LOCATION_FLAG","").strip() or "🌐"
SERVER_LOCATION={"country":"نامشخص","country_code":"","flag":ABYSS_LOCATION_FLAG,"source":"unavailable"}
def _random_asset_path(prefix):
    """A stable-per-install, unguessable path segment for a transport endpoint."""
    return "/" + prefix + "/" + secrets.token_hex(12)


PROFILES=[
    {"key":"ws","label":"WebSocket","network":"ws","path":"","port":10001,"mode":None,"path_prefix":"ws"},
    {"key":"httpupgrade","label":"HTTPUpgrade","network":"httpupgrade","path":"","port":10002,"mode":None,"path_prefix":"hu"},
    {"key":"xhttp_auto","label":"XHTTP · auto","network":"xhttp","path":"","port":10003,"mode":"auto","path_prefix":"stream"},
    {"key":"xhttp_packet_up","label":"XHTTP · packet-up","network":"xhttp","path":"","port":10004,"mode":"packet-up","path_prefix":"packet"},
    {"key":"xhttp_stream_up","label":"XHTTP · stream-up · آزمایشی","network":"xhttp","path":"","port":10005,"mode":"stream-up","experimental":True,"path_prefix":"stream-up"},
    {"key":"xhttp_stream_one","label":"XHTTP · stream-one · آزمایشی","protocol":"vless","network":"xhttp","path":"","port":10006,"mode":"stream-one","experimental":True,"path_prefix":"stream-one"},
    {"key":"trojan_ws","label":"Trojan · WebSocket TLS","protocol":"trojan","network":"ws","path":"","port":10007,"mode":None,"path_prefix":"trojan"},
    {"key":"vmess_ws","label":"VMess · WebSocket TLS","protocol":"vmess","network":"ws","path":"","port":10008,"mode":None,"path_prefix":"vmess"},
    {"key":"ws_alt","label":"WebSocket · مسیر جایگزین","network":"ws","path":"","port":10010,"mode":None,"subscription_label":"vless-ws-alt","path_prefix":"connect"},
    {"key":"httpupgrade_alt","label":"HTTPUpgrade · مسیر جایگزین","network":"httpupgrade","path":"","port":10011,"mode":None,"subscription_label":"vless-httpupgrade-alt","path_prefix":"upgrade"},
    {"key":"xhttp_stream_up_alt","label":"XHTTP · stream-up · مسیر جایگزین · آزمایشی","network":"xhttp","path":"","port":10012,"mode":"stream-up","experimental":True,"subscription_label":"xhttp-stream-up-alt","path_prefix":"stream-up-alt"},
    {"key":"xhttp_stream_one_alt","label":"XHTTP · stream-one · مسیر جایگزین · آزمایشی","network":"xhttp","path":"","port":10013,"mode":"stream-one","experimental":True,"subscription_label":"xhttp-stream-one-alt","path_prefix":"stream-one-alt"},
    {"key":"ss_ws","label":"Shadowsocks 2022 · WebSocket TLS","protocol":"shadowsocks","network":"ws","path":"","port":10009,"mode":None,"path_prefix":"ss"},
]

DATA_DIR=Path(os.getenv("DATA_DIR") or os.getenv("RAILWAY_VOLUME_MOUNT_PATH") or "/data"); DATA_DIR.mkdir(parents=True,exist_ok=True)
DB_PATH=DATA_DIR/"panel.sqlite3"; XRAY_CONFIG=DATA_DIR/"xray.json"; XRAY_PID_FILE=DATA_DIR/"xray.pid"
INBOUNDS_INC=DATA_DIR/"inbounds.inc"
XRAY_BIN=os.getenv("XRAY_BIN","/usr/local/bin/xray"); PUBLIC_DOMAIN=os.getenv("RAILWAY_PUBLIC_DOMAIN","").strip()
BASE_URL=os.getenv("BASE_URL","").strip().rstrip("/")

# Optional direct TCP Reality profile: only present when Railway TCP Proxy variables exist.
TCP_REALITY_INTERNAL_PORT=10014
def railway_tcp_reality_profile():
    domain=os.getenv("RAILWAY_TCP_PROXY_DOMAIN","").strip()
    external_port=os.getenv("RAILWAY_TCP_PROXY_PORT","").strip()
    application_port=os.getenv("RAILWAY_TCP_APPLICATION_PORT","").strip()
    if not domain or not external_port or application_port!=str(TCP_REALITY_INTERNAL_PORT):
        return None
    try:
        parsed=urlsplit("//"+domain)
        port=int(external_port)
    except (ValueError,TypeError):
        return None
    if parsed.hostname!=domain or not parsed.hostname or not (1<=port<=65535) or any(ch.isspace() for ch in domain):
        return None
    return {"key":"vless_reality_tcp","label":"VLESS · REALITY · TCP مستقیم",
        "protocol":"vless","network":"raw","path":"","port":TCP_REALITY_INTERNAL_PORT,
        "mode":None,"security":"reality","listen":"0.0.0.0", # nosec B104
        "flow":"xtls-rprx-vision",
        "tcp_proxy_domain":domain,"tcp_proxy_port":port}
_tcp_reality_profile=railway_tcp_reality_profile()
if _tcp_reality_profile:
    PROFILES.append(_tcp_reality_profile)

def configured_support_url():
    """Return a validated optional support URL from the environment."""
    value=os.getenv("SUPPORT_URL","").strip()
    if not value or any(ord(char) <= 32 for char in value):
        return ""
    try:
        parsed=urlsplit(value)
        _=parsed.port
    except ValueError:
        return ""
    if parsed.scheme.lower() not in ("http","https") or not parsed.hostname or parsed.username is not None or parsed.password is not None:
        return ""
    return value


def inject_support_links(page):
    """Wire support anchors only when a valid administrator-provided URL exists."""
    url=configured_support_url()
    if not url or not isinstance(page,str):
        return page
    safe=html_escape(url,quote=True)
    return page.replace('href="#support-link-not-configured"',f'href="{safe}" target="_blank" rel="noopener noreferrer"')

LOG=logging.getLogger("void"); logging.basicConfig(level=os.getenv("LOG_LEVEL","INFO").upper())
xray_proc=None; xray_lock=asyncio.Lock(); restore_lock=asyncio.Lock()
_XRAY_RESTART_FAILURES=0
_XRAY_NEXT_RESTART_AT=0.0

def utc_now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
@contextmanager
def db():
    """Open one short-lived SQLite unit of work and always close its connection."""
    DATA_DIR.mkdir(parents=True,exist_ok=True)
    c=sqlite3.connect(DB_PATH,timeout=30,isolation_level="DEFERRED")
    c.row_factory=sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=30000")
    try:
        yield c
        c.commit()
    except BaseException:
        c.rollback()
        raise
    finally:
        c.close()
def password_hash(password,salt=None):
    salt=salt or secrets.token_bytes(16); digest=hashlib.scrypt(password.encode(),salt=salt,n=2**14,r=8,p=1,dklen=32)
    return f"scrypt${base64.urlsafe_b64encode(salt).decode()}${base64.urlsafe_b64encode(digest).decode()}"
def verify_password(password,encoded):
    try:
        scheme,salt,expected=encoded.split("$",2)
        if scheme!="scrypt": return False
        actual=password_hash(password,base64.urlsafe_b64decode(salt)).split("$",2)[2]
        return hmac.compare_digest(actual,expected)
    except (ValueError,TypeError): return False
def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY CHECK(id=1),password_hash TEXT NOT NULL,password_changed_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS panel_admins(id TEXT PRIMARY KEY,username TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('owner','admin','viewer')),enabled INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL,password_changed_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY,name TEXT NOT NULL,client_uuid TEXT NOT NULL UNIQUE,sub_token TEXT NOT NULL UNIQUE,enabled INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL,note TEXT NOT NULL DEFAULT '',expires_at TEXT,quota_bytes INTEGER,used_bytes INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS resellers(id TEXT PRIMARY KEY,username TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,quota_bytes INTEGER NOT NULL CHECK(quota_bytes>0),enabled INTEGER NOT NULL DEFAULT 1,parent_id TEXT,created_at TEXT NOT NULL,FOREIGN KEY(parent_id) REFERENCES resellers(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT NOT NULL,level TEXT NOT NULL,message TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS profile_feedback(id INTEGER PRIMARY KEY AUTOINCREMENT,client_id TEXT NOT NULL,carrier TEXT NOT NULL,profile_key TEXT NOT NULL,result TEXT NOT NULL CHECK(result IN ('ok','fail')),latency_ms INTEGER,created_at TEXT NOT NULL,user_agent TEXT NOT NULL DEFAULT '',UNIQUE(client_id,carrier,profile_key));
        CREATE TABLE IF NOT EXISTS metrics_history(
            sampled_at INTEGER PRIMARY KEY,
            recorded_traffic_bytes INTEGER NOT NULL DEFAULT 0,
            cpu_percent REAL,
            memory_used_percent REAL
        );
        CREATE INDEX IF NOT EXISTS idx_metrics_history_sampled_at ON metrics_history(sampled_at DESC);
        CREATE TABLE IF NOT EXISTS client_usage_history(client_id TEXT NOT NULL,sampled_at INTEGER NOT NULL,used_bytes INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(client_id,sampled_at));
        CREATE INDEX IF NOT EXISTS idx_client_usage_history_sampled_at ON client_usage_history(client_id,sampled_at DESC);
        CREATE INDEX IF NOT EXISTS idx_client_usage_history_retention ON client_usage_history(sampled_at);
        CREATE INDEX IF NOT EXISTS idx_profile_feedback_carrier ON profile_feedback(carrier,profile_key,created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_clients_created ON clients(created_at DESC);
        """)
        # Remove persisted values from the retired per-profile account-capacity feature.
        c.execute("DELETE FROM settings WHERE key LIKE 'profile_max_clients:%' OR key='profile_max_clients'")
        feedback_columns={row["name"] for row in c.execute("PRAGMA table_info(profile_feedback)")}
        if "latency_ms" not in feedback_columns:
            c.execute("ALTER TABLE profile_feedback ADD COLUMN latency_ms INTEGER")
        if not c.execute("SELECT id FROM admins WHERE id=1").fetchone():
            # First-run bootstrap credentials requested for the self-hosted project.
            # Existing databases are never reset here; this only applies when no admin exists.
            pw="admin"
            changed=utc_now()
            c.execute("INSERT INTO admins VALUES(1,?,?)",(password_hash(pw),changed))
            p=DATA_DIR/"INITIAL_ADMIN_PASSWORD.txt"; p.write_text(f"Username: admin\nPassword: {pw}\n",encoding="utf-8")
            try: p.chmod(0o600)
            except OSError: pass
            LOG.warning("Initial administrator credential saved to %s; change it after signing in",p)
        # Migrate the existing single-admin credential without changing its password.
        legacy=c.execute("SELECT password_hash,password_changed_at FROM admins WHERE id=1").fetchone()
        if legacy and not c.execute("SELECT id FROM panel_admins WHERE username='admin'").fetchone():
            c.execute("INSERT INTO panel_admins(id,username,password_hash,role,enabled,created_at,password_changed_at) VALUES(?,?,?,?,1,?,?)",
                ("owner-admin","admin",legacy["password_hash"],"owner",legacy["password_changed_at"],legacy["password_changed_at"]))
        # The bootstrap file is only a first-login record. Do not reset the password
        # from it on restart: the administrator may already have changed credentials.
        initial_file=DATA_DIR/"INITIAL_ADMIN_PASSWORD.txt"
        if initial_file.exists():
            try: initial_file.chmod(0o600)
            except OSError: pass
        # Safe in-place migration for persistent databases created by older releases.
        cols={row["name"] for row in c.execute("PRAGMA table_info(clients)")}
        for name, declaration in (("expires_at","TEXT"),("quota_bytes","INTEGER"),("used_bytes","INTEGER NOT NULL DEFAULT 0"),("profile_keys","TEXT")):
            if name not in cols: c.execute(f"ALTER TABLE clients ADD COLUMN {name} {declaration}")
        if "owner_id" not in cols: c.execute("ALTER TABLE clients ADD COLUMN owner_id TEXT")
        c.execute("CREATE INDEX IF NOT EXISTS idx_clients_owner ON clients(owner_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_resellers_parent ON resellers(parent_id)")
        c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('created_at',?)",(utc_now(),))
def _resolve_asset_paths():
    """Load persisted random paths, rejecting malformed or duplicate Nginx locations."""
    with db() as c:
        saved={row["key"]:row["value"] for row in c.execute(
            "SELECT key,value FROM settings WHERE key LIKE 'asset_path:%'")}
        used_paths=set()
        for profile in PROFILES:
            if profile["network"]=="raw":
                continue
            setting="asset_path:"+profile["key"]
            path=saved.get(setting)
            expected=r"/"+re.escape(profile["path_prefix"])+r"/[0-9a-f]{24}"
            if not path or not re.fullmatch(expected,str(path)) or path in used_paths:
                path=_random_asset_path(profile["path_prefix"])
                while path in used_paths:
                    path=_random_asset_path(profile["path_prefix"])
                c.execute(
                    "INSERT INTO settings(key,value) VALUES(?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (setting,path),
                )
            saved[setting]=path
            used_paths.add(path)
            profile["path"]=path


def _write_inbounds_inc():
    """Render nginx locations for every transport profile from the resolved paths."""
    lines=[]
    for profile in PROFILES:
        if profile["network"]=="raw" or not profile["path"]:
            continue
        if profile["network"] in ("ws","httpupgrade"):
            lines.append(
                f"location = {profile['path']} {{\n"
                f"    proxy_pass http://127.0.0.1:{profile['port']};\n"
                f"    include /etc/nginx/ws.inc;\n"
                f"}}")
        else:
            lines.append(
                f"location ^~ {profile['path']} {{\n"
                f"    proxy_pass http://127.0.0.1:{profile['port']};\n"
                f"    proxy_http_version 1.1;\n"
                f"    proxy_set_header Host $host;\n"
                f"    proxy_set_header Connection \"\";\n"
                f"    proxy_connect_timeout 10s;\n"
                f"    proxy_read_timeout 300s;\n"
                f"    proxy_send_timeout 300s;\n"
                f"    proxy_socket_keepalive on;\n"
                f"    proxy_buffering off;\n"
                f"    proxy_request_buffering off;\n"
                f"}}")
    INBOUNDS_INC.write_text("\n".join(lines)+"\n",encoding="utf-8")

def event(level,message):
    LOG.log(getattr(logging,level.upper(),logging.INFO),message)
    try:
        with db() as c:
            c.execute("INSERT INTO events(at,level,message) VALUES(?,?,?)",(utc_now(),level.upper(),message[:500]))
            c.execute("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 250)")
    except Exception: LOG.exception("event storage failed")
def get_clients(include_client_uuid=False, owner_id=None, scoped=False):
    cols="id,name,client_uuid,enabled,created_at,note,expires_at,quota_bytes,used_bytes,owner_id,profile_keys" if include_client_uuid else "id,name,enabled,created_at,note,expires_at,quota_bytes,used_bytes,owner_id,profile_keys"
    with db() as c:
        # cols is selected only from the two fixed allowlisted projections above.
        if scoped: return [dict(r) for r in c.execute(f"SELECT {cols} FROM clients WHERE owner_id=? ORDER BY created_at DESC",(owner_id,))]  # nosec B608
        return [dict(r) for r in c.execute(f"SELECT {cols} FROM clients ORDER BY created_at DESC")]  # nosec B608
def get_profile_flags():
    with db() as c:
        saved={row["key"]:row["value"] for row in c.execute("SELECT key,value FROM settings WHERE key LIKE 'profile:%'")}
    return {p["key"]:saved.get("profile:"+p["key"],"0" if p.get("experimental") else "1")=="1" for p in PROFILES}

def get_ss2022_server_password():
    with db() as c:
        row=c.execute("SELECT value FROM settings WHERE key='ss2022_server_password'").fetchone()
        if row: return row["value"]
        generated=base64.b64encode(secrets.token_bytes(16)).decode()
        c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('ss2022_server_password',?)",(generated,))
        return c.execute("SELECT value FROM settings WHERE key='ss2022_server_password'").fetchone()["value"]

def get_reality_tcp_settings():
    """Return a persistent Xray REALITY keypair and camouflage target."""
    with db() as c:
        row=c.execute("SELECT value FROM settings WHERE key='reality_tcp_config'").fetchone()
        if row:
            try:
                saved=json.loads(row["value"])
                if all(saved.get(k) for k in ("private_key","public_key","short_id","server_name","target")):
                    return saved
            except (TypeError,ValueError):
                pass
    if not Path(XRAY_BIN).is_file():
        raise RuntimeError("The optional TCP REALITY profile requires the Xray binary.")
    # Fixed Xray binary and literal arguments; no shell is invoked.
    result=subprocess.run([XRAY_BIN,"x25519"],capture_output=True,text=True,timeout=10)  # nosec B603
    if result.returncode:
        raise RuntimeError("Xray could not generate REALITY keys: "+(result.stderr or result.stdout)[-300:])
    values={}
    for line in (result.stdout or "").splitlines():
        key,sep,value=line.partition(":")
        if sep: values["".join(ch for ch in key.strip().lower() if ch.isalnum())]=value.strip()
    private_key=values.get("privatekey")
    public_key=values.get("passwordpublickey") or values.get("password") or values.get("publickey")
    if not private_key or not public_key:
        raise RuntimeError("Unrecognized Xray x25519 output; REALITY profile was not enabled.")
    server_name=os.getenv("VOID_REALITY_SERVER_NAME","www.microsoft.com").strip()
    target=os.getenv("VOID_REALITY_TARGET","").strip() or server_name+":443"
    parsed=urlsplit("//"+target)
    try:
        target_port=parsed.port
    except ValueError:
        target_port=None
        invalid_port=True
    else:
        invalid_port=False
    if (not server_name or parsed.hostname is None or invalid_port or
        any(ch.isspace() for ch in server_name+target) or
        any(ch in server_name for ch in "/?#@") or any(ch in target for ch in "/?#@") or
        (target_port is not None and not (1<=target_port<=65535))):
        raise RuntimeError("VOID_REALITY_SERVER_NAME / VOID_REALITY_TARGET is invalid.")
    generated={"private_key":private_key,"public_key":public_key,"short_id":secrets.token_hex(8),
        "server_name":server_name,"target":target}
    with db() as c:
        c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('reality_tcp_config',?)",
                  (json.dumps(generated,separators=(",",":")),))
        row=c.execute("SELECT value FROM settings WHERE key='reality_tcp_config'").fetchone()
    return json.loads(row["value"])

def client_is_expired(expires_at):
    if not expires_at:
        return False
    try:
        value=str(expires_at).replace("Z","+00:00")
        expiry=datetime.fromisoformat(value)
        if expiry.tzinfo is None:
            expiry=expiry.replace(tzinfo=timezone.utc)
        return expiry <= datetime.now(timezone.utc)
    except (TypeError,ValueError):
        # Fail closed on corrupt expiry metadata.
        return True

def client_is_active(client):
    if not client.get("enabled"):
        return False
    if client_is_expired(client.get("expires_at")):
        return False
    quota=client.get("quota_bytes")
    return quota is None or int(client.get("used_bytes") or 0) < int(quota)

def valid_name(name:Any):
    if not isinstance(name,str): raise HTTPException(422,"Client name must be text")
    name=" ".join(name.strip().split())
    if not name or len(name)>64 or any(ord(x)<32 for x in name): raise HTTPException(422,"Client name must be 1–64 printable characters")
    return name
def make_xray_config():
    all_clients=[x for x in get_clients(True) if client_is_active(x)]
    ins=[{"tag":"api","listen":"127.0.0.1","port":10085,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1","port":10085,"network":"tcp"}}]
    flags=get_profile_flags()
    for profile in PROFILES:
        if not flags[profile["key"]]: continue
        port,network,path=profile["port"],profile["network"],profile["path"]
        profile_clients=[]
        for client in all_clients:
            try: selected=json.loads(client.get("profile_keys") or "null")
            except (TypeError,ValueError): selected=None
            if selected is None or profile["key"] in selected:
                profile_clients.append({"id":client["client_uuid"],"email":f"client-{client['id']}"})
        clients=profile_clients
        security=profile.get("security","none")
        stream={"network":network,"security":security}
        transport_settings={"ws":"wsSettings","httpupgrade":"httpupgradeSettings","xhttp":"xhttpSettings"}
        if network in transport_settings:
            transport_config={"path":path,**({"mode":profile["mode"]} if profile["mode"] else {})}
            stream[transport_settings[network]]=transport_config
        elif network!="raw":
            raise ValueError("Unsupported Xray network: "+network)
        if security=="reality":
            reality=get_reality_tcp_settings()
            stream["realitySettings"]={"show":False,"target":reality["target"],"xver":0,
                "serverNames":[reality["server_name"]],"privateKey":reality["private_key"],
                "shortIds":[reality["short_id"]]}
        protocol=profile.get("protocol","vless")
        if protocol=="vless":
            settings={"clients":[{"id":x["id"],"email":x["email"],**({"flow":profile["flow"]} if profile.get("flow") else {})} for x in clients],"decryption":"none"}
        elif protocol=="trojan":
            settings={"clients":[{"password":x["id"],"email":x["email"]} for x in clients]}
        elif protocol=="vmess":
            settings={"clients":[{"id":x["id"],"alterId":0,"email":x["email"]} for x in clients]}
        elif protocol=="shadowsocks":
            ss_clients=[{"password":base64.b64encode(hashlib.sha256(x["id"].encode()).digest()[:16]).decode(),"email":x["email"]} for x in clients]
            settings={"method":"2022-blake3-aes-128-gcm","password":get_ss2022_server_password(),"network":"tcp","clients":ss_clients}
        else:
            raise ValueError("Unsupported profile protocol: "+protocol)
        inbound={"tag":f"in-{profile['key']}","listen":profile.get("listen","127.0.0.1"),"port":port,"protocol":protocol,"settings":settings,"streamSettings":stream}
        ins.append(inbound)
    return {"log":{"loglevel":"debug" if os.getenv("ABYSS_TEST_MODE")=="1" else "warning"},"api":{"tag":"api","services":["StatsService"]},"stats":{},"policy":{"levels":{"0":{"statsUserUplink":True,"statsUserDownlink":True}}},"inbounds":ins,"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"},{"protocol":"freedom","tag":"api"}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["api"],"outboundTag":"api"}]}}
def validate_and_write_xray():
    tmp=XRAY_CONFIG.with_suffix(".tmp"); tmp.write_text(json.dumps(make_xray_config(),indent=2),encoding="utf-8"); tmp.replace(XRAY_CONFIG)
    if Path(XRAY_BIN).exists():
        # Fixed Xray binary and literal arguments; no shell is invoked.
        r=subprocess.run([XRAY_BIN,"run","-test","-config",str(XRAY_CONFIG)],capture_output=True,text=True,timeout=15)  # nosec B603
        if r.returncode: raise RuntimeError("Xray configuration test failed: "+(r.stderr or r.stdout)[-1000:])
def xray_api_ready(timeout=0.5):
    try:
        with socket.create_connection(("127.0.0.1",10085),timeout=timeout): return True
    except OSError:
        return False


def read_container_memory():
    """Return cgroup memory usage and Xray RSS when the container exposes them."""
    def read_value(paths):
        for path in paths:
            try:
                value=Path(path).read_text(encoding="ascii").strip()
                if value and value != "max": return int(value)
            except (OSError,ValueError):
                continue
        return None
    used=read_value(("/sys/fs/cgroup/memory.current","/sys/fs/cgroup/memory/memory.usage_in_bytes"))
    limit=read_value(("/sys/fs/cgroup/memory.max","/sys/fs/cgroup/memory/memory.limit_in_bytes"))
    if limit is not None and limit >= (1<<60): limit=None
    rss=0
    for status in Path("/proc").glob("[0-9]*/status"):
        try:
            lines=status.read_text(encoding="ascii",errors="ignore").splitlines()
            if not lines or not lines[0].startswith("Name:") or lines[0].split(":",1)[1].strip()!="xray": continue
            for line in lines:
                if line.startswith("VmRSS:"):
                    rss=max(rss,int(line.split()[1])*1024); break
        except (OSError,ValueError,IndexError):
            continue
    percent=round(used*100/limit,1) if used is not None and limit else None
    return {"used_bytes":used,"limit_bytes":limit,"used_percent":percent,"xray_rss_bytes":rss}


async def start_xray():
    global xray_proc, _XRAY_RESTART_FAILURES, _XRAY_NEXT_RESTART_AT
    async with xray_lock:
        await asyncio.to_thread(validate_and_write_xray)
        if not Path(XRAY_BIN).exists(): event("WARNING","Xray is not installed; control dashboard remains available."); return
        if xray_proc and xray_proc.poll() is None:
            # Flush counters before every Xray restart so client create/pause/edit
            # operations do not silently discard traffic accumulated since the last poll.
            try:
                pending=await asyncio.to_thread(read_xray_stats)
                await asyncio.to_thread(apply_xray_stats,pending)
            except Exception as e: event("WARNING",f"Could not flush Xray usage before restart: {e}")
            old_proc=xray_proc; old_proc.terminate()
            try: await asyncio.to_thread(old_proc.wait,timeout=4)
            except subprocess.TimeoutExpired:
                old_proc.kill(); await asyncio.to_thread(old_proc.wait,timeout=2)
        err_path=DATA_DIR/"xray-stderr.log"
        try:
            # Keep the persistent volume bounded if a repeated upstream failure
            # produces verbose Xray diagnostics.
            if err_path.exists() and err_path.stat().st_size>=8*1024*1024:
                second=DATA_DIR/"xray-stderr.log.2"
                first=DATA_DIR/"xray-stderr.log.1"
                if second.exists(): second.unlink()
                if first.exists(): first.replace(second)
                err_path.replace(first)
        except OSError as e:
            LOG.warning("Could not rotate Xray log: %s",e)
        err=open(err_path,"ab")
        # Fixed Xray executable and literal arguments; no shell is invoked.
        try: xray_proc=subprocess.Popen([XRAY_BIN,"run","-config",str(XRAY_CONFIG)],stdout=err,stderr=err)  # nosec B603
        finally: err.close()
        XRAY_PID_FILE.write_text(str(xray_proc.pid),encoding="ascii")
        for _ in range(15):
            if xray_proc.poll() is not None: raise RuntimeError(f"Xray exited; inspect {DATA_DIR / 'xray-stderr.log'}")
            if await asyncio.to_thread(xray_api_ready):
                _XRAY_RESTART_FAILURES=0; _XRAY_NEXT_RESTART_AT=0.0
                return
            await asyncio.sleep(.2)
        raise RuntimeError("Xray process started but its local API did not become ready")
def read_xray_stats():
    if not Path(XRAY_BIN).exists(): return {}
    # Fixed Xray binary and local API arguments; no shell is invoked.
    result=subprocess.run([XRAY_BIN,"api","statsquery","--server=127.0.0.1:10085","--pattern","user>>>client-","--reset"],capture_output=True,text=True,timeout=8)  # nosec B603
    if result.returncode: raise RuntimeError((result.stderr or result.stdout)[-500:])
    try: payload=json.loads(result.stdout)
    except json.JSONDecodeError: raise RuntimeError("Xray stats API returned invalid JSON")
    stats={}
    for item in payload.get("stat",payload.get("stats",[])):
        name=str(item.get("name","")); value=int(item.get("value",0))
        # user>>>client-<client UUID>>>traffic>>>uplink/downlink
        bits=name.split(">>>")
        if len(bits)>=4 and bits[0]=="user" and bits[1].startswith("client-") and bits[2]=="traffic":
            cid=bits[1].removeprefix("client-")
            stats.setdefault(cid,0); stats[cid]+=max(0,value)
    return stats

def apply_xray_stats(stats):
    if not stats: return
    with db() as c:
        for key,delta in stats.items():
            if delta<=0: continue
            # Accept legacy 8-character emails during a rolling upgrade, but
            # use the full UUID for new Xray stats to avoid prefix collisions.
            if len(key)==8:
                c.execute("UPDATE clients SET used_bytes=used_bytes+? WHERE substr(id,1,8)=?",(int(delta),key))
            else:
                c.execute("UPDATE clients SET used_bytes=used_bytes+? WHERE id=?",(int(delta),key))

CLIENT_USAGE_HISTORY_SAMPLE_SECONDS=3600
CLIENT_USAGE_HISTORY_RETENTION_SECONDS=90*86400
_LAST_USAGE_HISTORY_SWEEP=0
_LAST_USAGE_HISTORY_CLEANUP=0

def record_client_usage_history(now=None, client_id=None):
    """Store hourly per-client cumulative usage; sweep and prune at most hourly."""
    global _LAST_USAGE_HISTORY_SWEEP, _LAST_USAGE_HISTORY_CLEANUP
    now=int(time.time() if now is None else now)
    # The quota monitor wakes every 10 seconds. Avoid walking every client's
    # history index on every wake: a full-table sample is only needed hourly.
    if client_id is None:
        sweep_due=(_LAST_USAGE_HISTORY_SWEEP==0 or now<_LAST_USAGE_HISTORY_SWEEP or
                   now-_LAST_USAGE_HISTORY_SWEEP>=CLIENT_USAGE_HISTORY_SAMPLE_SECONDS)
        if not sweep_due:
            return
    else:
        sweep_due=False
    cleanup_due=(_LAST_USAGE_HISTORY_CLEANUP==0 or now<_LAST_USAGE_HISTORY_CLEANUP or
                 now-_LAST_USAGE_HISTORY_CLEANUP>=CLIENT_USAGE_HISTORY_SAMPLE_SECONDS)
    with db() as c:
        if client_id is None:
            rows=c.execute(
                "SELECT c.id,c.used_bytes,(SELECT MAX(h.sampled_at) FROM client_usage_history h WHERE h.client_id=c.id) AS last_sampled_at FROM clients c"
            ).fetchall()
        else:
            rows=c.execute(
                "SELECT c.id,c.used_bytes,(SELECT MAX(h.sampled_at) FROM client_usage_history h WHERE h.client_id=c.id) AS last_sampled_at FROM clients c WHERE c.id=?",
                (client_id,)
            ).fetchall()
        for row in rows:
            last=row["last_sampled_at"]
            if last is None or now-int(last)>=CLIENT_USAGE_HISTORY_SAMPLE_SECONDS:
                c.execute(
                    "INSERT OR REPLACE INTO client_usage_history(client_id,sampled_at,used_bytes) VALUES(?,?,?)",
                    (row["id"],now,max(0,int(row["used_bytes"] or 0)))
                )
        if cleanup_due:
            c.execute(
                "DELETE FROM client_usage_history WHERE sampled_at < ?",
                (now-CLIENT_USAGE_HISTORY_RETENTION_SECONDS,)
            )
            c.execute("DELETE FROM client_usage_history WHERE client_id NOT IN (SELECT id FROM clients)")
    if client_id is None:
        _LAST_USAGE_HISTORY_SWEEP=now
    if cleanup_due:
        _LAST_USAGE_HISTORY_CLEANUP=now

def get_client_usage_history(client_id, days=90, now=None):
    now=int(time.time() if now is None else now)
    days=max(1,min(90,int(days)))
    try:
        record_client_usage_history(now=now,client_id=client_id)
        with db() as c:
            rows=c.execute(
                "SELECT sampled_at,used_bytes FROM client_usage_history WHERE client_id=? AND sampled_at>=? ORDER BY sampled_at",
                (client_id,now-days*86400)
            ).fetchall()
        return [{"at":int(row["sampled_at"]),"used_bytes":max(0,int(row["used_bytes"] or 0))} for row in rows]
    except Exception as e:
        LOG.warning("Usage history unavailable for client %s: %s",str(client_id)[:8],e)
        return []

async def enforce_client_limits():
    # Expiry and already-recorded quota enforcement must continue even while
    # Xray is down; only the live counter query depends on a running process.
    if Path(XRAY_BIN).exists() and xray_proc and xray_proc.poll() is None:
        stats=await asyncio.to_thread(read_xray_stats)
        await asyncio.to_thread(apply_xray_stats,stats)
    try:
        record_client_usage_history()
    except Exception as e:
        LOG.warning("Client usage history sample failed: %s",e)
    auto_disabled=[]
    with db() as c:
        rows=[dict(x) for x in c.execute("SELECT id,name,enabled,expires_at,quota_bytes,used_bytes FROM clients")]
        for row in rows:
            if not row["enabled"]: continue
            expired=client_is_expired(row["expires_at"])
            exhausted=bool(row["quota_bytes"] is not None and int(row["used_bytes"] or 0)>=int(row["quota_bytes"]))
            if expired or exhausted:
                c.execute("UPDATE clients SET enabled=0 WHERE id=?",(row["id"],))
                auto_disabled.append((row["name"],"expired" if expired else "quota reached"))
    # Log after closing the database transaction to avoid nested SQLite writers.
    for name,reason in auto_disabled:
        event("INFO",f"Client {name!r} automatically disabled: {reason}.")
    # Apply any auto-disabled clients to Xray once, but do not prevent the DB
    # enforcement from completing if the engine is currently unavailable.
    if auto_disabled and Path(XRAY_BIN).exists():
        try:
            await start_xray()
        except Exception as e:
            event("ERROR",f"Could not apply automatically disabled clients to Xray: {e}")

async def monitor():
    global _XRAY_RESTART_FAILURES, _XRAY_NEXT_RESTART_AT
    last_memory_warning=0.0
    while True:
        # A small per-cycle offset avoids every instance hitting Xray and SQLite
        # on the exact same second boundary.
        await asyncio.sleep(10 + secrets.randbelow(4))
        if Path(XRAY_BIN).exists():
            stopped=xray_proc is None or xray_proc.poll() is not None
            api_ready=False if stopped else await asyncio.to_thread(xray_api_ready)
            if (stopped or not api_ready) and time.monotonic()>=_XRAY_NEXT_RESTART_AT:
                try:
                    event("WARNING","Xray watchdog is recovering an unavailable engine/API.")
                    await start_xray()
                except Exception as e:
                    _XRAY_RESTART_FAILURES+=1
                    delay=min(300,10*(2**min(_XRAY_RESTART_FAILURES-1,5)))
                    _XRAY_NEXT_RESTART_AT=time.monotonic()+delay
                    event("ERROR",f"Xray recovery failed; retry scheduled in {delay}s: {e}")
        try:
            memory=await asyncio.to_thread(read_container_memory)
            if memory["used_percent"] is not None and memory["used_percent"]>=90 and time.monotonic()-last_memory_warning>=300:
                last_memory_warning=time.monotonic()
                event("WARNING",f"Container memory usage is high ({memory['used_percent']}%).")
        except Exception as e: LOG.debug("Container memory metrics unavailable: %s",e)
        try: await enforce_client_limits()
        except Exception as e: event("ERROR",f"Client usage/expiry monitor failed: {e}")
@asynccontextmanager
async def lifespan(app):
    global ABYSS_LOCATION_FLAG, SERVER_LOCATION
    init_db()
    _resolve_asset_paths()
    _write_inbounds_inc()
    if os.getenv("ABYSS_TEST_MODE")=="1" and not (
        os.getenv("ABYSS_LOCATION_FLAG","").strip()
        or os.getenv("ABYSS_LOCATION_COUNTRY","").strip()
    ):
        SERVER_LOCATION={"country":"نامشخص","country_code":"","flag":"🌐","source":"test"}
        ABYSS_LOCATION_FLAG="🌐"
    else:
        try:
            # Explicit overrides remain deterministic in CI; otherwise test mode
            # keeps the offline/unknown fallback and never performs a GeoIP lookup.
            SERVER_LOCATION=await asyncio.to_thread(lookup_server_location,DATA_DIR)
            ABYSS_LOCATION_FLAG=str(SERVER_LOCATION.get("flag") or "🌐")
        except Exception as e:
            event("WARNING",f"Server country lookup unavailable: {e}")
    try: await start_xray()
    except Exception as e: event("ERROR",f"Xray startup failed: {e}")
    task=asyncio.create_task(monitor())
    sales_bot_task=None
    sales_bot_init=globals().get("_sales_bot_init_tables")
    sales_bot_worker=globals().get("_sales_bot_worker")
    if callable(sales_bot_init): sales_bot_init()
    if callable(sales_bot_worker):
        sales_bot_task=asyncio.create_task(sales_bot_worker())
    try:
        yield
    finally:
        if sales_bot_task:
            sales_bot_task.cancel()
            try: await sales_bot_task
            except asyncio.CancelledError: pass
        task.cancel()
        try: await task
        except asyncio.CancelledError: pass
        if xray_proc and xray_proc.poll() is None and hasattr(xray_proc,"terminate"):
            xray_proc.terminate()
            if hasattr(xray_proc,"wait"):
                try: await asyncio.to_thread(xray_proc.wait,timeout=4)
                except subprocess.TimeoutExpired:
                    xray_proc.kill(); await asyncio.to_thread(xray_proc.wait,timeout=2)
        XRAY_PID_FILE.unlink(missing_ok=True)
app=FastAPI(title=APP_NAME,docs_url=None,redoc_url=None,openapi_url=None,lifespan=lifespan,telemetry={"tracing":False,"metrics":False,"logs":False})

@app.get("/brand-logo", include_in_schema=False)
async def brand_logo():
    logo_path=Path(__file__).with_name("abyss-tunnel-logo.jpg")
    if not logo_path.is_file():
        raise HTTPException(status_code=404,detail="Logo asset not found")
    return FileResponse(logo_path,media_type="image/jpeg",headers={"Cache-Control":"public, max-age=86400"})

class RememberMeSessionMiddleware(SessionMiddleware):
    """Use a session cookie by default; remember-me sessions expire after 30 days."""

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await super().__call__(scope, receive, send)
            return

        initial_session_was_empty = True
        raw_cookie = Request(scope).cookies.get(self.session_cookie)
        if raw_cookie:
            try:
                signed = raw_cookie.encode("utf-8")
                unpacked = self.signer.unsign(signed)
                candidate = json.loads(base64.b64decode(unpacked))
                max_age = 30 * 24 * 60 * 60 if isinstance(candidate, dict) and candidate.get("remember_me") is True else 8 * 60 * 60
                verified = self.signer.unsign(signed, max_age=max_age)
                decoded = json.loads(base64.b64decode(verified))
                scope["session"] = decoded if isinstance(decoded, dict) else {}
                initial_session_was_empty = False
            except (BadSignature, ValueError, TypeError, UnicodeDecodeError):
                scope["session"] = {}
        else:
            scope["session"] = {}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                if scope["session"]:
                    data = base64.b64encode(json.dumps(scope["session"]).encode("utf-8"))
                    data = self.signer.sign(data)
                    max_age = "Max-Age=2592000; " if scope["session"].get("remember_me") is True else ""
                    header_value = f"{self.session_cookie}={data.decode('utf-8')}; path={self.path}; {max_age}{self.security_flags}"
                    headers = MutableHeaders(scope=message)
                    headers.append("Set-Cookie", header_value)
                elif not initial_session_was_empty:
                    header_value = f"{self.session_cookie}=null; path={self.path}; expires=Thu, 01 Jan 1970 00:00:00 GMT; {self.security_flags}"
                    headers = MutableHeaders(scope=message)
                    headers.append("Set-Cookie", header_value)
            await send(message)

        await self.app(scope, receive, send_wrapper)

sf=DATA_DIR/".session_secret"
if not sf.exists():
    sf.write_text(secrets.token_urlsafe(48),encoding="ascii")
    try: sf.chmod(0o600)
    except OSError: pass
app.add_middleware(RememberMeSessionMiddleware,secret_key=sf.read_text().strip(),session_cookie="abyss_session",max_age=28800,same_site="strict",https_only=os.getenv("COOKIE_SECURE","1")!="0")
@app.middleware("http")
async def headers(request,call_next):
    r=await call_next(request); r.headers["X-Content-Type-Options"]="nosniff"; r.headers["X-Frame-Options"]="DENY"; r.headers["Referrer-Policy"]="no-referrer"; return r
def require_admin(r):
    if r.session.get("admin") is True:
        admin_id=r.session.get("admin_id","owner-admin")
        with db() as c:
            account=c.execute("SELECT role,enabled,password_changed_at FROM panel_admins WHERE id=?",(admin_id,)).fetchone()
        if not account or not account["enabled"]:
            r.session.clear()
            raise HTTPException(401,"Administrator account is disabled or no longer exists")
        if r.session.get("admin_password_changed_at") != account["password_changed_at"]:
            r.session.clear()
            raise HTTPException(401,"Administrator password changed; please sign in again")
        r.session["admin_role"]=account["role"]
        return
    rid=r.session.get("reseller_id")
    if not rid: raise HTTPException(401,"Authentication required")
    with db() as c:
        current=c.execute("SELECT id,enabled,parent_id FROM resellers WHERE id=?",(rid,)).fetchone()
        if not current or not current["enabled"]:
            r.session.clear()
            raise HTTPException(401,"Reseller account is disabled")
        parent_id=current["parent_id"]
        while parent_id:
            parent=c.execute("SELECT id,enabled,parent_id FROM resellers WHERE id=?",(parent_id,)).fetchone()
            if not parent or not parent["enabled"]:
                r.session.clear()
                raise HTTPException(401,"Parent reseller account is disabled")
            parent_id=parent["parent_id"]
def require_role(r,*roles):
    require_admin(r)
    role=r.session.get("admin_role","owner") if r.session.get("admin") is True else "reseller"
    if role not in roles: raise HTTPException(403,"Insufficient permissions")
def is_root(r): return r.session.get("admin") is True and r.session.get("admin_role","owner")=="owner"
def owner_id_for(r):
    if r.session.get("admin") is True: return None
    return str(r.session.get("reseller_id",""))
def require_root(r):
    require_role(r,"owner")
def require_client_access(r,cid):
    if is_root(r): return
    with db() as c: row=c.execute("SELECT owner_id FROM clients WHERE id=?",(cid,)).fetchone()
    if not row or row["owner_id"] != owner_id_for(r): raise HTTPException(404,"Client not found")
def reseller_allocated(c,rid):
    a=c.execute("SELECT COALESCE(SUM(quota_bytes),0) n FROM clients WHERE owner_id=?",(rid,)).fetchone()["n"]
    b=c.execute("SELECT COALESCE(SUM(quota_bytes),0) n FROM resellers WHERE parent_id=?",(rid,)).fetchone()["n"]
    return int(a or 0)+int(b or 0)
def reseller_remaining(rid):
    with db() as c:
        row=c.execute("SELECT quota_bytes,enabled FROM resellers WHERE id=?",(rid,)).fetchone()
        if not row or not row["enabled"]: raise HTTPException(403,"Reseller account is disabled")
        return int(row["quota_bytes"])-reseller_allocated(c,rid)
def reseller_allocated_for(rid):
    with db() as c:
        return reseller_allocated(c,rid)
def assert_reseller_chain_enabled(c,rid):
    current_id=rid
    seen=set()
    while current_id:
        if current_id in seen:
            raise HTTPException(403,"Invalid reseller hierarchy")
        seen.add(current_id)
        row=c.execute("SELECT enabled,parent_id FROM resellers WHERE id=?",(current_id,)).fetchone()
        if not row or not row["enabled"]:
            raise HTTPException(403,"Reseller account or parent is disabled")
        current_id=row["parent_id"]
def require_csrf(r,allow_viewer=False):
    require_admin(r)
    if not allow_viewer and r.session.get("admin") is True and r.session.get("admin_role")=="viewer":
        raise HTTPException(403,"Read-only viewer account")
    a=r.session.get("csrf",""); b=r.headers.get("x-csrf-token","")
    if not a or not b or not hmac.compare_digest(str(a),b): raise HTTPException(403,"Invalid CSRF token")
def rate_check(r,key,limit=8,window=300):
    now=int(time.time())
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        k="rate:"+key; row=c.execute("SELECT value FROM settings WHERE key=?",(k,)).fetchone()
        if not row: c.execute("INSERT INTO settings VALUES(?,?)",(k,f"{now}:1")); return True
        try: start,count=map(int,row["value"].split(":",1))
        except Exception: start,count=now,limit
        if now-start>=window: c.execute("UPDATE settings SET value=? WHERE key=?",(f"{now}:1",k)); return True
        if count>=limit: return False
        c.execute("UPDATE settings SET value=? WHERE key=?",(f"{start}:{count+1}",k)); return True

LOGIN='''<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400..800&display=swap" rel="stylesheet"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="color-scheme" content="dark"><title>Abyss Tunnel · ورود</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:18px;background:radial-gradient(ellipse at 50% 0,#163a43 0,transparent 52%),#080b12;color:#edf2ff;font:15px system-ui,-apple-system,sans-serif}.card{width:min(420px,100%);padding:clamp(22px,6vw,34px);border:1px solid #263b49;border-radius:22px;background:rgba(16,22,34,.96);box-shadow:0 24px 90px #0006}h1{margin:12px 0 8px;font-size:clamp(26px,7vw,34px)}p{line-height:1.9}.mint{color:#8de8d6;letter-spacing:.13em;font-size:11px;font-weight:800}.muted{color:#91a3b4}label{display:block;margin:16px 0 7px;font-size:13px}input{width:100%;min-width:0;padding:13px;border-radius:10px;border:1px solid #2a3548;background:#090e17;color:white;font:inherit}input:focus{outline:2px solid #76e4d1;outline-offset:1px}button{width:100%;padding:13px;margin-top:16px;background:#8de8d6;color:#061412;border:0;border-radius:10px;font:inherit;font-weight:800;cursor:pointer}.err{color:#ff9f9f;font-size:12px;overflow-wrap:anywhere}.symbol{display:grid;place-items:center;width:44px;height:44px;border:1px solid #2c5958;border-radius:13px;background:#102b30;color:#8de8d6;font-size:23px;margin-top:24px}.app-shell{display:grid;grid-template-columns:250px minmax(0,1fr);min-height:100dvh;max-width:1700px;margin:0 auto;background:#080b12}
.sidebar{position:sticky;top:0;height:100dvh;align-self:start;padding:22px 14px;border-left:1px solid #202d3b;background:linear-gradient(180deg,#0d141e,#090d14);z-index:25}
.side-brand{padding:9px 10px 23px;color:#8de8d6;font-size:13px;font-weight:850;letter-spacing:.12em}
.side-caption{padding:12px 10px 7px;color:#687d91;font-size:10px;letter-spacing:.12em}
.side-nav{display:grid;gap:6px}.nav-item{width:100%;text-align:right;display:flex;align-items:center;gap:11px;padding:12px;border:1px solid transparent;border-radius:11px;background:transparent;color:#9eafc0}
.nav-item:hover,.nav-item.active{background:#12242b;border-color:#24474a;color:#8de8d6}.nav-icon{width:25px;text-align:center;font-size:16px}
.workspace{min-width:0;width:100%;max-width:1400px;margin:0 auto;padding:20px clamp(12px,2vw,28px) 38px}
#menuToggle{display:none}.nav-hidden{display:none!important}.section-heading{margin-top:7px;font-size:20px;font-weight:800;color:#eaf5f7}
.top{padding:8px 0 15px;border-bottom:1px solid #1e2a38}.stats{margin-top:18px}
@media(max-width:850px){.app-shell{display:block}.sidebar{position:fixed;top:0;right:0;bottom:0;width:min(290px,84vw);height:100dvh;transform:translateX(105%);transition:transform .2s ease;box-shadow:none;border-left:1px solid #263748}.sidebar.open{transform:translateX(0);box-shadow:0 0 0 9999px #02050bc7}#menuToggle{display:inline-flex;position:sticky;top:8px;z-index:28;margin:8px 8px 0 auto;padding:10px 13px;background:#10252b;border-color:#2a5555;color:#8de8d6}.workspace{padding-top:8px}}
@media(prefers-reduced-motion:reduce){.sidebar{transition:none}}
</style><style id="abyss-premium-upgrade">
:root{color-scheme:dark;--abyss-bg:#050505;--abyss-panel:#0d0d0e;--abyss-line:#2a2a2d;--abyss-mint:#c1c2c6;--abyss-text:#eeeeef;--abyss-muted:#9b9ba0}
html{scroll-behavior:smooth}body{background-color:var(--abyss-bg)}body:before{content:"";position:fixed;inset:0;pointer-events:none;z-index:-1;background:linear-gradient(116deg,transparent 0 13%,rgba(190,190,195,.025) 13.08%,transparent 13.2% 38%,rgba(190,190,195,.018) 38.08%,transparent 38.2% 67%,rgba(190,190,195,.022) 67.08%,transparent 67.2%),linear-gradient(164deg,transparent 0 27%,rgba(190,190,195,.016) 27.08%,transparent 27.2% 58%,rgba(190,190,195,.02) 58.08%,transparent 58.2%),radial-gradient(ellipse at 50% 0%,rgba(255,255,255,.025),transparent 48%)}
.card,.panel,.box,.section,.stat,.metric,.client-card{border-color:var(--abyss-line)!important;box-shadow:0 12px 36px rgba(0,0,0,.14);transition:border-color .18s ease,transform .18s ease,box-shadow .18s ease}
button,.btn,a.button{transition:filter .15s ease,transform .15s ease,box-shadow .15s ease}button:hover,.btn:hover,a.button:hover{filter:brightness(1.08);transform:translateY(-1px)}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--abyss-mint);outline-offset:3px}
input,select,textarea{max-width:100%;min-width:0}table{display:block;max-width:100%;overflow-x:auto;border-collapse:collapse}main,.container,.wrap{min-width:0}
@media(max-width:600px){body{font-size:14px}main,.container,.wrap{padding-left:12px!important;padding-right:12px!important}.card,.panel,.box{border-radius:15px!important}.row{flex-wrap:wrap}.row>*{max-width:100%}button,.btn{min-height:42px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
</style><style id="abyss-login-premium">body{overflow:hidden;background:radial-gradient(ellipse at 15% 20%,rgba(38,107,112,.23),transparent 38%),radial-gradient(ellipse at 85% 85%,rgba(42,61,100,.22),transparent 40%),#070a10}.card{position:relative;overflow:hidden;border-color:#2b4653;background:linear-gradient(155deg,rgba(17,27,41,.98),rgba(9,14,23,.98));box-shadow:0 32px 110px #0009,0 0 0 1px #8de8d60a}.card:before{content:"";position:absolute;inset:0 0 auto;height:2px;background:linear-gradient(90deg,transparent,#8de8d6,#547a9c,transparent)}.mint{font-size:10px;letter-spacing:.19em}.symbol{width:54px;height:54px;margin-top:26px;border-radius:17px;border-color:#396b6a;background:linear-gradient(145deg,#163b3d,#0d1c27);box-shadow:0 10px 35px #0005;font-size:25px}form{margin-top:20px}label{color:#b8c9d7}button{box-shadow:0 10px 26px #8de8d61b}button:hover{filter:brightness(1.06)}@media(max-width:420px){.card{border-radius:19px}.symbol{margin-top:20px}}</style><style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head><body class="login-page"><main class="card"><div class="abyss-brand-row login-brand"><img class="abyss-logo-image" src="/brand-logo" alt="" aria-hidden="true"><span class="brand-name">ABYSS TUNNEL<small>• I T A •</small></span></div><h1>ورود به پنل مدیریت</h1><p class="muted">برای ادامه، اطلاعات خود را وارد کنید.</p><form method="post"><input type="hidden" name="csrf_token" value="{{CSRF}}"><label for="username">نام کاربری</label><div class="login-input-wrap"><span class="login-input-icon" aria-hidden="true">♙</span><input id="username" name="username" placeholder="نام کاربری" autocomplete="username" required></div><label for="password">رمز عبور</label><div class="login-input-wrap"><span class="login-input-icon" aria-hidden="true">♧</span><input id="password" type="password" name="password" placeholder="رمز عبور" autocomplete="current-password" required><button type="button" class="login-password-toggle" aria-label="نمایش رمز عبور" aria-pressed="false" onclick="const i=document.getElementById('password');i.type=i.type==='password'?'text':'password';this.textContent=i.type==='text'?'◌':'◉';this.setAttribute('aria-pressed',i.type==='text');this.setAttribute('aria-label',i.type==='text'?'پنهان کردن رمز عبور':'نمایش رمز عبور')">◉</button></div><div class="login-extra-row"><label class="remember-option"><input type="checkbox" name="remember_me" value="on"><span>مرا به خاطر بسپار</span></label><a href="#" onclick="document.getElementById('loginHelpDialog').showModal();return false">فراموشی رمز عبور؟</a></div><p class="err">{{ERROR}}</p><button>ورود</button></form></main></body></html>'''
DASH='''<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400..800&display=swap" rel="stylesheet"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Abyss Tunnel</title><style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#080b12;color:#edf2ff;font:14px system-ui,-apple-system,sans-serif}.wrap{max-width:1100px;margin:auto;padding:22px 14px}.card{background:#101622;border:1px solid #222d40;border-radius:14px;padding:17px;margin:14px 0}.top,.row,.client{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}.mint{color:#76e4d1;font-size:11px;letter-spacing:.12em}.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}.num{font-size:26px;font-weight:750}.fields{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-top:14px}input,button{font:inherit;border-radius:8px;padding:10px}input{min-width:0;width:100%;background:#090e17;color:white;border:1px solid #2a3548}button{cursor:pointer;background:#14202b;color:white;border:1px solid #2d3b50}button.primary{background:#76e4d1;color:#07120f;font-weight:700}.tools{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.client{padding:14px 0;border-top:1px solid #222d40}.client-info{min-width:180px;flex:1}.actions{display:flex;gap:6px;flex-wrap:wrap}.small{font-size:11px;color:#8794ac;line-height:1.8}.section-title{font-weight:700}.hidden{display:none!important}#status{color:#76e4d1}.client-name{overflow-wrap:anywhere}dialog{width:min(720px,calc(100% - 20px));max-height:90dvh;overflow:auto;padding:20px;border:1px solid #304254;border-radius:18px;background:#101722;color:#edf2ff;box-shadow:0 25px 90px #0009}dialog::backdrop{background:#02050bd9;backdrop-filter:blur(5px)}.modal-top{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px}.modal-top h2{font-size:18px;margin:0}.sub-layout{display:grid;grid-template-columns:minmax(0,1fr) 170px;gap:16px;align-items:start}.sub-field{margin:12px 0}.sub-field label{display:block;font-size:12px;color:#9babc0;margin-bottom:6px}.sub-field input{direction:ltr;text-align:left;font-size:12px}.sub-buttons{display:flex;flex-wrap:wrap;gap:8px}.qr-preview{width:170px;max-width:100%;background:white;border-radius:12px;padding:8px;aspect-ratio:1}.danger{border-color:#70404a;color:#ffb5bd}.profile-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:13px}.profile-setting{display:flex;align-items:center;gap:10px;padding:12px;border:1px solid #27384a;border-radius:10px;background:#0b111b;min-width:0}.profile-setting input{width:18px;height:18px;accent-color:#76e4d1;flex-shrink:0}.profile-setting span{overflow-wrap:anywhere}.button-link{display:inline-flex;align-items:center;padding:10px;border-radius:8px;border:1px solid #2d3b50;background:#14202b;color:white;text-decoration:none;font:inherit}@media(max-width:700px){.stats{grid-template-columns:1fr 1fr}.fields{grid-template-columns:1fr 1fr}.wrap{padding:14px 10px}.actions button{padding:8px;font-size:12px}}@media(max-width:560px){.sub-layout{grid-template-columns:1fr}.profile-grid{grid-template-columns:1fr}.qr-preview{width:145px;display:block;margin:8px auto 0}}@media(max-width:420px){.stats,.fields{grid-template-columns:1fr}}
</style><style id="telegram-support-modal">
#telegramSupportDialog.telegram-support-dialog{width:min(390px,calc(100% - 32px));max-width:390px;margin:auto;padding:28px 25px 22px;border:1px solid rgba(195,195,202,.24);border-radius:20px;background:radial-gradient(ellipse at 50% 0,rgba(170,170,182,.10),transparent 58%),linear-gradient(155deg,#151518,#0b0b0d 78%);color:#ededf0;text-align:center;box-shadow:0 28px 100px rgba(0,0,0,.72),inset 0 1px rgba(255,255,255,.035)}
#telegramSupportDialog .telegram-support-symbol{display:grid;place-items:center;width:43px;height:43px;margin:0 auto 15px;border:1px solid #44444a;border-radius:14px;background:linear-gradient(145deg,#222226,#101013);color:#d8d8dd;font-size:23px;box-shadow:0 8px 26px #0007}
#telegramSupportDialog h2{margin:0 0 10px;color:#f1f1f3;font-size:19px;font-weight:750}
#telegramSupportDialog p{margin:0;color:#b1b1b8;font-size:13px;line-height:2}
#telegramSupportDialog .telegram-support-actions{display:grid;grid-template-columns:1fr;gap:9px;margin-top:22px}
#telegramSupportDialog .telegram-support-join,#telegramSupportDialog .telegram-support-dismiss{display:flex;align-items:center;justify-content:center;width:100%;min-height:43px;padding:10px 14px;border:1px solid #414147;border-radius:11px;font:inherit;font-size:13px;font-weight:700;text-decoration:none;cursor:pointer;transition:background .16s ease,border-color .16s ease,transform .16s ease}
#telegramSupportDialog .telegram-support-join{background:linear-gradient(135deg,#e1e1e5,#bfc0c6);border-color:#d0d0d5;color:#111114}
#telegramSupportDialog .telegram-support-dismiss{background:#17171b;border-color:#303036;color:#c5c5cc}
#telegramSupportDialog .telegram-support-join:hover,#telegramSupportDialog .telegram-support-dismiss:hover{transform:translateY(-1px);filter:brightness(1.08)}
#telegramSupportDialog .telegram-support-status{min-height:0;margin-top:8px;color:#d4a3a3;font-size:11px}
@media(max-width:420px){#telegramSupportDialog.telegram-support-dialog{padding:24px 19px 19px}}
</style><style id="abyss-premium-upgrade">
:root{color-scheme:dark;--abyss-bg:#050505;--abyss-panel:#0d0d0e;--abyss-line:#2a2a2d;--abyss-mint:#c1c2c6;--abyss-text:#eeeeef;--abyss-muted:#9b9ba0}
html{scroll-behavior:smooth}body{background-color:var(--abyss-bg)}body:before{content:"";position:fixed;inset:0;pointer-events:none;z-index:-1;background:radial-gradient(ellipse at 80% -10%,rgba(43,130,125,.16),transparent 42%),radial-gradient(ellipse at 0% 40%,rgba(37,66,107,.13),transparent 42%)}
.card,.panel,.box,.section,.stat,.metric,.client-card{border-color:var(--abyss-line)!important;box-shadow:0 12px 36px rgba(0,0,0,.14);transition:border-color .18s ease,transform .18s ease,box-shadow .18s ease}
button,.btn,a.button{transition:filter .15s ease,transform .15s ease,box-shadow .15s ease}button:hover,.btn:hover,a.button:hover{filter:brightness(1.08);transform:translateY(-1px)}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--abyss-mint);outline-offset:3px}
input,select,textarea{max-width:100%;min-width:0}table{display:block;max-width:100%;overflow-x:auto;border-collapse:collapse}main,.container,.wrap{min-width:0}
@media(max-width:600px){body{font-size:14px}main,.container,.wrap{padding-left:12px!important;padding-right:12px!important}.card,.panel,.box{border-radius:15px!important}.row{flex-wrap:wrap}.row>*{max-width:100%}button,.btn{min-height:42px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
</style><style id="abyss-premium-layout">.app-shell{max-width:1800px;grid-template-columns:258px minmax(0,1fr)}.sidebar{padding:26px 16px;background:linear-gradient(180deg,#0d1620,#080c13);border-left:1px solid #263849;overflow-y:auto;overscroll-behavior:contain;scrollbar-width:thin;scrollbar-color:#343438 transparent}.side-brand{font-size:14px;letter-spacing:.16em;padding:10px 12px 25px}.side-caption{font-size:10px;letter-spacing:.14em}.nav-item{font-size:13px;min-height:43px}.nav-item.active{box-shadow:inset -3px 0 #8de8d6}.workspace{max-width:1460px;padding:26px clamp(14px,2.5vw,36px) 46px}.top{align-items:center;gap:18px;padding:12px 0 20px}.top .tools{justify-content:flex-start;flex-wrap:wrap}.section-heading{font-size:23px;letter-spacing:-.02em}.stats{gap:14px}.stats>.card,.workspace>section.card{border-radius:18px;padding:21px;background:linear-gradient(145deg,#111b28,#0c121c)}.fields{grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}.field{display:grid;gap:7px;min-width:0;color:#9aafc1;font-size:12px}.field input,.field select{height:44px;padding:11px 12px;border-radius:11px;background:#080e17;border-color:#2c3d50}.field input:focus,.field select:focus{border-color:#8de8d6;box-shadow:0 0 0 3px #8de8d61c}.workspace .section-title{font-size:16px}.workspace .small{line-height:1.85}.workspace .client{padding:16px 0;border-top-color:#263647}.workspace .actions{gap:7px}.workspace button,.workspace .button-link{border-radius:10px;min-height:40px}.workspace button.primary{box-shadow:0 7px 22px #8de8d61a}.workspace #clients{display:grid;gap:9px}.workspace #clients .client{padding:14px;border:1px solid #263749;border-radius:13px;background:#0a111b}.workspace #subDialog{border-color:#304556}.workspace .stats .num{font-size:29px}.workspace [data-section-page]{scroll-margin-top:20px}#menuToggle{border-radius:12px;box-shadow:0 10px 25px #0005}.sidebar.open{box-shadow:0 0 0 9999px #02050bc7}.workspace .tools button{white-space:nowrap}@media(max-width:850px){.workspace{padding:10px 12px 30px}.top{padding-top:10px}.top .tools{gap:7px}.top .tools button{flex:1}.fields{grid-template-columns:1fr}.sidebar{z-index:60}.workspace>section.card{padding:15px}.stats>.card{padding:15px}}@media(min-width:851px){#menuToggle{display:none!important}}@media(prefers-reduced-motion:reduce){.nav-item,.workspace button{transition:none!important}}</style><style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head><body><main class="app-shell">
<button type="button" id="menuToggle" onclick="toggleSidebar()" aria-label="باز کردن منو">☰</button>
<aside class="sidebar" id="sidebar"><div class="side-brand abyss-brand-row" aria-label="AbyssTunnel · I.T.A."><span class="brand-name">AbyssTunnel<small>• I T A •</small></span></div><div class="sidebar-scroll-content"><div class="side-caption side-caption-top">مدیریت داشبورد</div><nav class="side-nav" aria-label="ناوبری داشبورد">
<button class="nav-item active" data-nav="dashboard" onclick="showSection('dashboard')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><rect x="14" y="14" width="6" height="6" rx="1"/></svg></span><span class="nav-label">داشبورد</span></button>
<button class="nav-item" data-nav="clients" onclick="showSection('clients')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="3.2"/><path d="M5 20c.5-3.6 3-5.5 7-5.5s6.5 1.9 7 5.5"/></svg></span><span class="nav-label">مدیریت کاربران</span></button><button class="nav-item" data-nav="create" onclick="showSection('create')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg></span><span class="nav-label">ساخت سرویس</span></button><button class="nav-item" data-nav="servers" onclick="showSection('servers')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="4" width="16" height="6" rx="1.5"/><rect x="4" y="14" width="16" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01M10 7h7M10 17h7"/></svg></span><span class="nav-label">مدیریت سرورها</span></button><button class="nav-item" data-nav="protocols" onclick="showSection('protocols')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="6" cy="5" r="2"/><circle cx="18" cy="19" r="2"/><circle cx="18" cy="5" r="2"/><path d="M6 7v5a4 4 0 0 0 4 4h6M14 5h2M18 7v10"/></svg></span><span class="nav-label">پروتکل‌ها</span></button><button class="nav-item" data-nav="reports" onclick="showSection('reports')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 18V9M10 18V5M16 18v-7M22 18V3" transform="translate(-1 1)"/></svg></span><span class="nav-label">گزارش‌ها</span></button>
<button class="nav-item" data-nav="reseller" onclick="showSection('reseller')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8" r="3"/><circle cx="17" cy="9" r="2.3"/><path d="M3 20c.3-3.3 2.4-5 6-5s5.7 1.7 6 5M15 15c3.6-.5 5.5 1.1 6 4"/></svg></span><span class="nav-label">حساب‌های نمایندگی و سهمیه</span></button>
<button class="nav-item" data-nav="settings" onclick="showSection('settings')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-1.8 1.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5v.2h-2.6v-.2a1.7 1.7 0 0 0-1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1-1.8-1.8.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H6.3v-2.6h.2a1.7 1.7 0 0 0 1.5-1 1.7 1.7 0 0 0-.3-1.9l-.1-.1 1.8-1.8.1.1a1.7 1.7 0 0 0 1.9.3 1.7 1.7 0 0 0 1-1.5v-.2h2.6v.2a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1 1.8 1.8-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.5 1h.2v2.6h-.2a1.7 1.7 0 0 0-1.5 1z"/></svg></span><span class="nav-label">تنظیمات اتصال</span></button>
<button class="nav-item" data-nav="diagnostics" onclick="showSection('diagnostics')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l1.6 6.4L20 11l-6.4 1.6L12 19l-1.6-6.4L4 11l6.4-1.6L12 3zM19 16l.7 2.3L22 19l-2.3.7L19 22l-.7-2.3L16 19l2.3-.7L19 16z"/></svg></span><span class="nav-label">عیب‌یابی هوشمند</span></button>
<button class="nav-item" data-nav="backup" data-owner-only onclick="showSection('backup')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="4" width="16" height="16" rx="2"/><path d="M8 4v4h8V4M8 14h8M8 17h5"/></svg></span><span class="nav-label">پشتیبان‌گیری</span></button>

<button class="nav-item" data-nav="admins" data-owner-only onclick="showSection('admins')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="3.2"/><path d="M5 20c.5-3.6 3-5.5 7-5.5s6.5 1.9 7 5.5"/></svg></span><span class="nav-label">مدیریت مدیران</span></button>
<button class="nav-item" data-nav="apikeys" data-owner-only onclick="showSection('apikeys')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8" r="3"/><circle cx="17" cy="9" r="2.3"/><path d="M3 20c.3-3.3 2.4-5 6-5s5.7 1.7 6 5M15 15c3.6-.5 5.5 1.1 6 4"/></svg></span><span class="nav-label">مدیریت کلیدهای API</span></button><button class="nav-item" data-nav="salesbot" data-owner-only onclick="showSection('salesbot')"><span class="nav-icon" aria-hidden="true">✦</span><span class="nav-label">بات فروش تلگرام</span></button>
<button class="nav-item" data-nav="events" onclick="showSection('events')"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 18V9M10 18V5M16 18v-7M22 18V3" transform="translate(-1 1)"/></svg></span><span class="nav-label">رویدادهای اخیر</span></button>
<a class="nav-item" href="/api-docs" target="_blank" rel="noopener"><span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14 4h6v6M20 4l-9 9"/><path d="M18 13v6a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h6"/></svg></span><span class="nav-label">مستندات API</span></a></nav>
<div class="abyss-utility-links" aria-label="پیوندهای پروژه"><a href="https://github.com/bodisbos-cmd/Void" target="_blank" rel="noopener">⌘ GitHub</a><a href="https://github.com/bodisbos-cmd/Void/stargazers" target="_blank" rel="noopener">☆ ستاره دادن</a><a href="#support-link-not-configured" onclick="if(this.getAttribute('href')==='#support-link-not-configured'){alert('لینک حمایت مالی هنوز تنظیم نشده است؛ متغیر SUPPORT_URL را در Railway تنظیم کن.');return false}">◇ حمایت از پروژه</a><a href="https://t.me/AbyssTunnel" target="_blank" rel="noopener noreferrer">✈ تلگرام</a><a href="#telegram-support" onclick="reopenTelegramSupport();return false">↻ نمایش دوبارهٔ پیام حمایت</a></div><div class="side-caption sidebar-account-caption">حساب کاربری</div><div class="sidebar-account-badge" aria-label="حساب فعلی"><span class="sidebar-account-avatar" aria-hidden="true">◉</span><span><b id="sidebarAccountUsername">admin</b><small id="sidebarAccountRole">مدیر کل</small></span></div><div class="side-caption sidebar-quick-caption">دسترسی سریع</div><div class="sidebar-quick-actions" aria-label="اقدامات حساب"><button type="button" onclick="changePassword()" data-i18n="changePassword">تغییر رمز عبور</button><button type="button" onclick="load()" data-i18n="refresh">به‌روزرسانی</button><button type="button" class="sidebar-logout" onclick="location.href='/logout'" data-i18n="logout">خروج</button></div><div class="sidebar-maker">ساخته‌شده با <b>AbyssTunnel</b><small>• I T A •</small></div></div></aside>
<div class="workspace"><header class="top"><div class="abyss-brand-row"><span class="brand-name"><b>AbyssTunnel</b><small>• I T A • · داشبورد مدیریت</small></span></div><div class="mint" data-i18n="tagline">داشبورد مدیریتی خصوصی</div><div id="sectionTitle" class="section-heading">نمای کلی</div><div class="tools"><input class="top-tools-search" id="globalSearch" type="search" placeholder="جست‌وجوی بخش‌ها و ابزارها…" aria-label="جست‌وجوی بخش‌ها و ابزارهای پنل" autocomplete="off" oninput="renderGlobalSearchResults()" onfocus="renderGlobalSearchResults()" onkeydown="if(event.key==='Enter'){event.preventDefault();runGlobalSearch()}else if(event.key==='Escape'){hideGlobalSearchResults()}"><div id="globalSearchResults" class="global-search-results" role="listbox" aria-label="نتایج جست‌وجوی پنل" hidden></div><button type="button" class="toolbar-icon" onclick="showSection('events')" title="رویدادهای اخیر" aria-label="رویدادهای اخیر"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg></button> <button id="langBtn" onclick="toggleLanguage()">English</button><button type="button" class="toolbar-icon" onclick="showPanelHelp()" title="راهنمای پنل" aria-label="راهنمای پنل">?</button><span class="account-badge"><span class="account-avatar" aria-hidden="true">◉</span><span class="account-copy"><b id="accountUsername">مدیر پنل</b><small id="accountRole">حساب مدیریت</small></span></span></div></header>
<section id="overviewStats" class="stats" data-section-page="dashboard"><div class="card"><span data-i18n="total">کل کاربران</span><div class="num" id="total">—</div></div><div class="card"><span data-i18n="active">کاربران فعال</span><div class="num" id="active">—</div></div><div class="card"><span>مصرف ثبت‌شده</span><div class="num" id="dashboardTraffic">—</div><div class="small">ترافیک ثبت‌شدهٔ داشبورد</div></div><div class="card"><span data-i18n="xray">وضعیت Xray</span><div class="num" id="xray">—</div></div></section>
<section id="dashboardUsageCard" class="card" data-section-page="dashboard"><div class="usage-chart-head"><div><div class="section-title">نمودار مصرف پهنای باند</div><div class="small">تاریخچهٔ واقعی مصرف ثبت‌شدهٔ سرویس‌ها؛ نمونه‌ها هر دقیقه ذخیره می‌شوند.</div></div><div class="usage-range-tabs" role="group" aria-label="بازهٔ نمودار مصرف"><button type="button" class="is-active" data-traffic-period="24h" aria-pressed="true" onclick="setTrafficChartPeriod('24h')">24h</button><button type="button" data-traffic-period="7d" aria-pressed="false" onclick="setTrafficChartPeriod('7d')">7d</button><button type="button" data-traffic-period="30d" aria-pressed="false" onclick="setTrafficChartPeriod('30d')">30d</button></div></div><section class="dashboard-resource-gauges" id="dashboardResourceGauges" aria-label="منابع زنده سرور"><div class="reference-page-head"><div><div class="section-title">منابع زنده سرور</div><div id="dashboardMetricNote" class="small" role="status" aria-live="polite">در حال دریافت وضعیت منابع…</div></div><span id="dashLocation" class="small">🌐 موقعیت نامشخص</span></div><div class="gauge-row"><div class="gauge-item"><div class="gauge" id="dashCpuGauge" style="--value:0"><span id="dashCpu">—</span></div><small>CPU</small></div><div class="gauge-item"><div class="gauge" id="dashRamGauge" style="--value:0"><span id="dashRam">—</span></div><small>RAM</small></div><div class="gauge-item"><div class="gauge" id="dashDiskGauge" style="--value:0"><span id="dashDisk">—</span></div><small>دیسک</small></div><div class="gauge-item"><div class="gauge" id="dashSpeedGauge" style="--value:0"><span id="dashSpeed">—</span></div><small>سرعت ثبت‌شده</small></div></div></section><div class="stats dashboard-live-extra"><div class="card"><span>میانگین بار</span><div class="num" id="dashLoad">—</div></div><div class="card"><span>مصرف کل ثبت‌شده</span><div class="num" id="dashTraffic">—</div></div></div><canvas id="usageSparkline" height="112" aria-label="نمودار واقعی مصرف ثبت‌شده بر حسب گیگابایت"></canvas><div id="chartLegend" class="chart-legend"><span><i class="net"></i>مصرف ثبت‌شده (GB)</span></div><div id="chartNote" class="small" style="margin-top:7px">تاریخچهٔ واقعی مصرف در حال جمع‌آوری است…</div></section>
<section class="card" data-section-page="clients"><div class="row"><div><div class="section-title" data-i18n="clients">مدیریت کاربران <span class="help-dot" title="ساخت سرویس، مدیریت زمان و حجم و کنترل دسترسی." aria-label="راهنمای مدیریت کاربران">؟</span></div><div class="small" data-i18n="clientHelp">ساخت سرویس، کنترل دسترسی و مدیریت لینک اشتراک</div></div><div class="users-search-actions"><input id="search" placeholder="جست‌وجوی نام یا شناسه…" oninput="scheduleClientRender()" data-i18n-placeholder="search"><button class="primary" type="button" onclick="showSection('create')">افزودن کاربر +</button></div></div>
<div class="clients-layout"><div id="clients" class="clients-table-wrap" style="margin-top:12px"></div><aside id="clientDetailsPanel" class="client-details-panel" aria-live="polite"><div class="small">یک سرویس را انتخاب کن تا جزئیاتش نمایش داده شود.</div></aside></div></section><section class="card" id="createServiceCard" data-section-page="create"><div class="reference-page-head"><div><div class="section-title">ساخت سرویس جدید <span class="help-dot" title="برای سرویس زمان، حجم و پروفایل‌های اتصال را مشخص کن." aria-label="راهنمای ساخت سرویس">؟</span></div><div class="small">سرویس را برای کاربر بساز؛ هر تغییری در محدودیت‌ها و پروفایل‌ها به همین سرویس اعمال می‌شود.</div></div></div><div class="creation-tabs" role="tablist" aria-label="بخش‌های ساخت سرویس"><button type="button" class="creation-tab is-active" role="tab" aria-selected="true" aria-controls="creationPanelGeneral" id="creationTabGeneral" onclick="switchCreationTab('general')">اطلاعات و محدودیت‌ها</button><button type="button" class="creation-tab" role="tab" aria-selected="false" aria-controls="creationPanelProfiles" id="creationTabProfiles" onclick="switchCreationTab('profiles')">پروتکل‌ها</button></div><div class="creation-tab-panel is-active" id="creationPanelGeneral" role="tabpanel" aria-labelledby="creationTabGeneral" data-creation-panel="general"><div class="fields creation-fields-general"><label class="field" for="name"><span>نام سرویس <b aria-hidden="true">*</b></span><input id="name" maxlength="64" placeholder="مثلاً کاربر تست" data-i18n-placeholder="name" title="نام نمایشی سرویس" autocomplete="off"></label><label class="field" for="note"><span>یادداشت (اختیاری)</span><input id="note" maxlength="300" placeholder="یادداشت داخلی برای شناسایی سرویس" data-i18n-placeholder="note"></label><label class="field" for="days"><span>اعتبار سرویس (روز)</span><input id="days" type="number" min="1" max="3650" placeholder="مثلاً 30" data-i18n-placeholder="days" title="خالی گذاشتن یعنی بدون انقضا" inputmode="numeric"></label><label class="field" for="quota"><span>حجم سرویس (GB)</span><input id="quota" type="number" min="1" max="100000" placeholder="مثلاً 20" data-i18n-placeholder="quota" title="خالی گذاشتن یعنی بدون محدودیت حجم" inputmode="decimal"></label></div><p class="small creation-hint">نام سرویس، عنوانی است که مشتری می‌بیند؛ یادداشت، توضیح داخلی برای شناسایی است. اعتبار برحسب روز (خالی = بدون انقضا) و حجم برحسب GB (خالی = نامحدود) تعیین می‌شود. در تب پروتکل‌ها می‌توانی چند مسیر اتصال فعال را هم‌زمان برای سرویس انتخاب کنی.</p></div><div class="creation-tab-panel" id="creationPanelProfiles" role="tabpanel" aria-labelledby="creationTabProfiles" data-creation-panel="profiles" hidden><div class="section-title creation-panel-title">پروفایل‌های قابل ارائه <span class="help-dot" title="چند پروفایل را هم‌زمان انتخاب کن. فقط پروفایل‌های فعال سراسری قابل ارائه‌اند." aria-label="راهنمای انتخاب پروفایل‌ها">؟</span></div><div id="clientProfileChoices" class="profile-grid"></div></div><div class="row creation-submit-row"><span class="small" id="creationFormHint">نام و محدودیت‌ها را تنظیم کن، سپس حداقل یک پروفایل فعال را انتخاب کن.</span><button class="primary" type="button" onclick="add()" data-i18n="create">ساخت سرویس</button></div></section>

<section class="card" id="serversPage" data-section-page="servers">
  <div class="reference-page-head"><div><div class="section-title">مدیریت سرورها</div><div class="small">وضعیت همین استقرار را می‌خواند؛ آدرس یا سرور فرضی نمایش داده نمی‌شود.</div></div><button type="button" onclick="loadServerStatus()">به‌روزرسانی</button></div>
  <div class="server-identity"><div><div class="small">سرور جاری · Railway</div><strong id="serverHost">در حال دریافت دامنه…</strong></div><span class="state-chip neutral" id="serverOverall">در انتظار بررسی</span></div>
  <div class="server-table-wrap"><table class="server-table"><thead><tr><th>نام سرور</th><th>آی‌پی / دامنه</th><th>Xray</th><th>وضعیت</th><th>عملیات</th></tr></thead><tbody id="serverTableBody"><tr><td colspan="5">در حال دریافت وضعیت…</td></tr></tbody></table></div>
  <div class="server-grid" id="serverStatusGrid"><article class="server-state"><div class="small">در حال خواندن وضعیت اجزای واقعی…</div></article></div>
  <div class="small" id="serverStatusNote" style="margin-top:14px;line-height:1.9">آزمون مسیر داخلی، تست واقعی اتصال از سیم‌کارت یا دستگاه مقصد نیست.</div>
</section>
<section class="card" id="protocolsPage" data-section-page="protocols">
  <div class="reference-page-head"><div><div class="section-title">پروتکل‌ها</div><div class="small">پروفایل‌های واقعی موجود در همین نسخه؛ روشن و خاموش کردن هر گزینه از تنظیمات Xray عبور می‌کند.</div></div><button type="button" onclick="loadProtocolCatalog()">به‌روزرسانی</button></div>
  <div id="protocolCatalog" class="protocol-catalog"><article class="protocol-state"><div class="small">در حال دریافت پروفایل‌ها…</div></article></div>
</section>
<section class="card" id="reportsPage" data-section-page="reports">
  <div class="reference-page-head"><div><div class="section-title">گزارش‌ها</div><div class="small">نتایج اعتبارسنجی Xray و مسیرهای داخلی، به‌همراه رویدادهای ثبت‌شدهٔ پنل.</div></div><button type="button" onclick="loadReports()">اجرای بررسی</button></div>
  <div class="report-summary" id="reportSummary">هنوز بررسی اجرا نشده است.</div>
  <div class="section-title" style="margin-top:4px">رویدادهای اخیر</div><div class="report-events" id="reportEvents"><div class="small">در انتظار رویدادها…</div></div>
  <div class="section-title" style="margin-top:18px">موارد نیازمند توجه</div><div class="report-issues" id="reportIssues"><div class="small">در انتظار بررسی…</div></div>
  <div class="section-title" style="margin-top:18px">وضعیت پروفایل‌های اتصال</div><div class="report-profiles" id="reportProfiles"></div>
  <div class="small" style="margin-top:12px;line-height:1.9">نکته: پاسخ دادن پورت و مسیر وب، اتصال واقعی کانفیگ یا پینگ کاربر را اثبات نمی‌کند؛ آن بخش باید با کلاینت و شبکهٔ مقصد بررسی شود.</div>
</section>
<section class="card" id="backupCard" data-section-page="backup"><div class="section-title">پشتیبان‌گیری و بازیابی <span class="help-dot" title="نسخهٔ پشتیبان شامل اطلاعات حساس و لینک‌های دسترسی است؛ محرمانه نگهش دار." aria-label="راهنمای پشتیبان‌گیری">؟</span></div><div class="small">فایل پشتیبان شامل اطلاعات حساس کاربران است؛ آن را محرمانه نگه دار.</div><div class="tools" style="margin-top:12px"><button class="primary" onclick="location.href='/api/backup'">دریافت نسخه پشتیبان</button><input id="restoreFile" type="file" accept=".sqlite3,.db,application/vnd.sqlite3"><button class="danger" onclick="restoreBackup()">بازیابی از فایل</button></div></section><section class="card" id="resellerCard" data-section-page="reseller"><div class="section-title">حساب‌های نمایندگی و تقسیم حجم</div><div class="small">بخشی از حجم تخصیص‌یافته‌ات را به یک نماینده بده. مجموع حجم سرویس‌ها و حساب‌های نمایندگی از سهمیه‌ات بیشتر نمی‌شود.</div><div class="fields"><input id="resellerUsername" maxlength="48" placeholder="نام کاربری نماینده"><input id="resellerPassword" type="password" placeholder="رمز عبور حداقل ۱۴ نویسه"><input id="resellerQuota" type="number" min="0.1" step="0.1" placeholder="حجم اختصاصی (GB)"><button class="primary" onclick="addReseller()">ساخت نماینده</button></div><div id="resellerList" style="margin-top:12px"></div><div id="allocationStatus" class="small"></div></section><section class="card" id="settingsCard" data-section-page="settings"><div class="section-title" data-i18n="settings">تنظیمات اتصال</div><div class="settings-tabs" role="group" aria-label="بخش‌های تنظیمات">
<button type="button" class="settings-tab active" data-settings-tab="settings" onclick="showSection('settings')">پروفایل‌ها</button>
<button type="button" class="settings-tab" data-settings-tab="backup" onclick="showSection('backup')">پشتیبان‌گیری</button>
<button type="button" class="settings-tab" data-settings-tab="reports" onclick="showSection('reports')">گزارش‌ها</button>
<button type="button" class="settings-tab" data-settings-tab="apikeys" onclick="showSection('apikeys')">کلیدهای API</button>
<button type="button" class="settings-tab" data-settings-tab="admins" onclick="showSection('admins')">مدیران</button>

</div><div class="small" data-i18n="settingsHelp">پروفایل‌های قابل ارائه در اشتراک و Xray را فعال یا غیرفعال کن.</div><div class="small" style="margin-top:8px">پروفایل‌های XHTTP با حالت‌های stream-up/stream-one و مسیرهای جایگزین آزمایشی‌اند؛ چون در آزمون تونل از درگاه HTTP/1.1 تایم‌اوت داشتند، پیش‌فرض خاموش‌اند. فقط برای آزمون دستی فعال‌شان کن.</div><div id="profileSettings" class="profile-grid"></div></section><section class="card" id="diagnosticsCard" data-section-page="diagnostics"><div class="section-title">عیب‌یابی هوشمند و پیشنهاد اتصال</div><div class="small">اعتبارسنجی Xray و Nginx، بررسی مسیرهای داخلی و پیشنهاد پروفایل بر پایهٔ گزارش واقعی کاربران هر اپراتور. این بررسی داخلی به‌تنهایی پینگ واقعی تونل را ثابت نمی‌کند.</div><div class="tools" style="margin-top:12px"><label class="small" for="diagnosticCarrier">اپراتور</label><select id="diagnosticCarrier"><option value="auto">نامشخص / انتخاب خودکار</option><option value="mci">همراه اول</option><option value="irancell">ایرانسل</option><option value="rightel">رایتل</option><option value="wifi">وای‌فای</option></select><button class="primary" onclick="runDiagnostics()">بررسی همه پروفایل‌ها</button><button data-owner-only class="danger" onclick="repairDiagnostics()">تعمیر امن و راه‌اندازی مجدد</button></div><div id="diagnosticSummary" class="small" style="margin-top:12px">هنوز بررسی اجرا نشده است.</div><div id="diagnosticResults" class="diag-grid"></div><div id="profileChecks" class="small" role="status" aria-live="polite" style="margin-top:12px">بررسی مسیرهای پروفایل هنوز اجرا نشده است.</div><div class="small" style="margin-top:12px">گزارش‌های تست از صفحهٔ اشتراک بر اساس اپراتور جمع می‌شوند؛ پیشنهادها پس از رسیدن به حداقل ۳ گزارش نمایش داده می‌شوند.</div></section>
<section class="card" id="adminUsersCard" data-section-page="admins" data-owner-only><div class="section-title">مدیریت حساب‌های مدیر</div><div class="small">مدیرکل/مالک اصلی: حساب مالک پنل و مدیریت کامل تنظیمات. مدیر: مدیریت کاربران و سرویس‌ها و بخش‌های مجاز، بدون دسترسی به امکانات مالک. مشاهده‌گر: فقط مشاهده؛ ساخت، ویرایش، حذف و تغییر تنظیمات برای او مسدود است. مدیرکل از همین قسمت ساخته نمی‌شود.</div><div class="fields"><input id="adminUsername" maxlength="32" placeholder="نام کاربری"><input id="adminPassword" type="password" placeholder="رمز قوی، حداقل ۱۴ نویسه"><select id="adminRole"><option value="admin">مدیر</option><option value="viewer">مشاهده‌گر</option></select><button class="primary" onclick="createPanelAdmin()">ساخت حساب</button></div><div id="adminUsersList" style="margin-top:12px"></div></section>
<section class="card" id="apiKeysCard" data-section-page="apikeys" data-owner-only><div class="section-title">مدیریت کلیدهای API پنل</div><div class="small">این صفحه برای ساخت، تعیین مجوز، تاریخ انقضا و لغو کلیدهای دسترسی برنامه‌های خارجی به API پنل است. «مستندات API» در منوی اصلی، راهنمای مسیرها و روش فراخوانی همین API است و مستندات کلید نمی‌سازد. این کلیدها با توکن ربات تلگرام از BotFather کاملاً جدا هستند. مقدار کامل کلید فقط یک بار نمایش داده می‌شود؛ آن را امن نگه دار و در GitHub قرار نده.</div><div class="fields"><input id="apiKeyName" maxlength="48" placeholder="نام کلید API"><select id="apiKeyExpiry"><option value="">بدون انقضا</option><option value="30">۳۰ روز</option><option value="90">۹۰ روز</option><option value="365">یک سال</option></select><button class="primary" onclick="createApiKey()">ساخت کلید API</button></div><div class="small" style="margin-top:8px">مجوزها: <label><input type="checkbox" class="apiScope" value="clients:read" checked> مشاهده کاربران</label> <label><input type="checkbox" class="apiScope" value="clients:write" checked> مدیریت کاربران</label> <label><input type="checkbox" class="apiScope" value="subscriptions:read" checked> لینک اشتراک</label> <label><input type="checkbox" class="apiScope" value="metrics:read" checked> آمار</label></div><div id="apiKeysList" style="margin-top:12px"></div><a class="button-link" href="/api-docs" target="_blank" rel="noopener">مستندات تعاملی API ↗</a><div class="small">GET/POST /api/v1/clients · PATCH/DELETE /api/v1/clients/{id} · GET /api/v1/system/metrics</div></section>
<section class="card" id="salesBotCard" data-section-page="salesbot" data-owner-only>
  <div class="reference-page-head"><div><div class="section-title">بات فروش تلگرام</div><div class="small">فروش سرویس همین پنل از طریق یک ربات تلگرام؛ اتصال با توکن BotFather و long polling انجام می‌شود و به هاست ربات جداگانه نیاز ندارد.</div></div><span class="state-chip neutral" id="salesBotStatus" data-loaded="false">در حال دریافت وضعیت…</span></div>
  <div class="tools sales-bot-tools" id="salesBotActionBar">
    <button type="button" class="sales-bot-test-button" onclick="testSalesBot()">بررسی اتصال تلگرام</button>
    <button type="button" class="primary sales-bot-save-button" onclick="saveSalesBotSettings()">ذخیره تنظیمات</button>
    <span id="salesBotActionStatus" class="small" role="status" aria-live="polite"></span>
  </div>
  <div class="sales-bot-summary">
    <article class="sales-bot-stat"><span class="small">نام کاربری ربات</span><strong id="salesBotUsername">—</strong></article>
    <article class="sales-bot-stat"><span class="small">کاربران ربات</span><strong id="salesBotUserCount">—</strong></article>
    <article class="sales-bot-stat"><span class="small">رسیدهای در انتظار بررسی</span><strong id="salesBotPendingCount">—</strong></article>
    <article class="sales-bot-stat"><span class="small">مجموع رسیدهای در انتظار</span><strong id="salesBotPendingAmount">—</strong></article>
  </div>
  <div class="sales-bot-guide">
    <div class="section-title">شروع سریع · چهار مرحله</div>
    <ol class="sales-bot-steps">
      <li><b>اتصال بات</b><p>توکن را از <code dir="ltr">BotFather</code> بگیر، در کادر توکن وارد کن و «بررسی اتصال تلگرام» را بزن. حتی بدون شناسه مدیر هم می‌توانی توکن و تنظیمات اولیه را ذخیره کنی.</p></li>
      <li><b>ثبت Owner</b><p>بعد از ذخیره توکن، در تلگرام به بات <code dir="ltr">/myid</code> بفرست. شناسه‌ای که دریافت می‌کنی را در کادر Owner قرار بده و دوباره ذخیره کن. تا ثبت Owner، منوی مشتری و همه عملیات بات غیرفعال می‌ماند.</p></li>
      <li><b>افزودن مدیرهای دیگر</b><p>برای هر مدیر، شناسه را در گروه نقش خودش وارد کن: پرداخت برای رسیدها، پشتیبانی برای پیام مشتری و فقط مشاهده برای دسترسی خواندن. حداقل یک Owner و حداکثر ۲۰ مدیر لازم است.</p></li>
      <li><b>راه‌اندازی فروش</b><p>شماره کارت معتبر و نام صاحب کارت را وارد کن، راهنمای پرداخت را بنویس و طرح‌ها را با حجم، مدت و قیمت صحیح بساز. برای هر طرح می‌توانی پروفایل‌های مجاز را جدا کنی.</p></li>
      <li><b>منوی مشتری و FAQ</b><p>عنوان شش دکمهٔ تلگرام و متن راهنمای مشتری را از بخش «منوی مشتری و سوالات متداول» تغییر بده. فرمان‌های <code dir="ltr">/faq</code> و <code dir="ltr">/help</code> همین متن را نمایش می‌دهند.</p></li>
    </ol>
    <details class="sales-bot-details">
      <summary>راهنمای دکمه‌ها و فرمان‌های تلگرام</summary>
      <div class="sales-bot-details-content">
        <p><b>🛒 خرید سرویس</b> یا <code dir="ltr">/buy</code>: طرح‌ها و قیمت‌های فعال را می‌بیند و با کیف پول خرید می‌کند.</p>
        <p><b>📦 سرویس‌های من</b> یا <code dir="ltr">/services</code>: لینک اشتراک، QR، تمدید و افزایش حجم را نشان می‌دهد.</p>
        <p><b>💳 کیف پول</b> یا <code dir="ltr">/wallet</code>: موجودی و روش شارژ را نشان می‌دهد. حداقل شارژ ۵۰٬۰۰۰ تومان است؛ برداشت نقدی نداریم.</p>
        <p><b>👥 دعوت دوستان</b> یا <code dir="ltr">/referral</code>: لینک دعوت و تعداد ثبت‌نام‌ها را نشان می‌دهد.</p>
        <p><b>🆘 پشتیبانی</b> یا <code dir="ltr">/support</code>: پیام مشتری را به Owner و مدیر پشتیبانی می‌فرستد.</p>
        <p><code dir="ltr">/start</code> شروع و پیام خوش‌آمد، <code dir="ltr">/help</code> راهنما و <code dir="ltr">/myid</code> شناسه عددی تلگرام را نشان می‌دهند. توضیح فرمان‌ها در منوی فرمان‌های خود تلگرام ثبت می‌شود.</p>
        <p>مدیر پشتیبانی با <code dir="ltr">/reply TELEGRAM_ID text</code> پاسخ می‌دهد؛ <code dir="ltr">/cancel</code> مرحله رد رسید یا پاسخ را لغو می‌کند. رسید عکس یا PDF پس از بررسی مدیر پرداخت یا Owner تأیید می‌شود.</p>
      </div>
    </details>
  </div>
  <div class="section-title">اتصال و تنظیمات فروشگاه</div>
  <div class="fields sales-bot-fields">
    <label class="field" for="salesBotToken"><span>توکن ربات از BotFather</span><input id="salesBotToken" type="password" autocomplete="new-password" placeholder="توکن را فقط هنگام اتصال یا تغییر وارد کن"></label>
    <textarea id="salesBotAdminId" hidden aria-hidden="true"></textarea><textarea id="salesBotAdminRoles" hidden aria-hidden="true"></textarea>
    <div class="sales-bot-role-groups">
      <section class="sales-bot-role-group sales-bot-owner-group"><div class="sales-bot-role-head"><b>Owner · مدیر اصلی</b><span>دسترسی کامل به همه عملیات مدیریتی بات</span></div><label class="field" for="salesBotOwnerIds"><span>شناسه تلگرام Owner</span><textarea id="salesBotOwnerIds" class="sales-bot-admin-list" rows="2" inputmode="numeric" placeholder="مثلاً 123456789"></textarea><small>شناسه حساب تلگرام خودت یا مدیر اصلی را اینجا وارد کن. هر خط یک شناسه؛ چند Owner هم می‌توانی ثبت کنی.</small></label></section>
      <section class="sales-bot-role-group"><div class="sales-bot-role-head"><b>مدیر پرداخت</b><span>بررسی، تأیید و رد رسیدها</span></div><label class="field" for="salesBotPaymentAdminIds"><span>شناسه‌های مدیر پرداخت</span><textarea id="salesBotPaymentAdminIds" class="sales-bot-admin-list" rows="2" inputmode="numeric" placeholder="هر خط یک شناسه"></textarea></label></section>
      <section class="sales-bot-role-group"><div class="sales-bot-role-head"><b>مدیر پشتیبانی</b><span>دریافت پیام مشتری و پاسخ‌گویی</span></div><label class="field" for="salesBotSupportAdminIds"><span>شناسه‌های مدیر پشتیبانی</span><textarea id="salesBotSupportAdminIds" class="sales-bot-admin-list" rows="2" inputmode="numeric" placeholder="هر خط یک شناسه"></textarea></label></section>
      <section class="sales-bot-role-group"><div class="sales-bot-role-head"><b>فقط مشاهده · Viewer</b><span>بدون اجازه تأیید پرداخت یا پاسخ مدیریتی</span></div><label class="field" for="salesBotViewerAdminIds"><span>شناسه‌های مشاهده‌گر</span><textarea id="salesBotViewerAdminIds" class="sales-bot-admin-list" rows="2" inputmode="numeric" placeholder="هر خط یک شناسه"></textarea></label></section>
    </div>
    <div class="small sales-bot-inline-help">هر شناسه را فقط در یک گروه قرار بده. مجموع مدیران حداکثر ۲۰ نفر است. این نقش‌ها مخصوص بات تلگرام‌اند و با نقش کاربران پنل تفاوت دارند.</div>
    <label class="field" for="salesBotCardNumber"><span>شماره کارت مقصد (۱۶ رقم)</span><input id="salesBotCardNumber" inputmode="numeric" autocomplete="off" maxlength="19" placeholder="0000 0000 0000 0000"></label>
    <label class="field" for="salesBotCardHolder"><span>نام صاحب کارت</span><input id="salesBotCardHolder" maxlength="80" placeholder="نام و نام خانوادگی"></label>
    <label class="field sales-bot-payment-field" for="salesBotPaymentInfo"><span>اطلاعات تکمیلی پرداخت و راهنمای واریز</span><textarea id="salesBotPaymentInfo" rows="4" maxlength="2000" placeholder="راهنما: پس از واریز، تصویر رسید را در بات ارسال کن."></textarea></label>
  </div>
  <div class="small" id="salesBotTokenHint">توکن ذخیره‌شده هرگز دوباره به مرورگر برگردانده نمی‌شود. برای تغییر، توکن جدید را وارد کن؛ برای نگه‌داشتن توکن فعلی، این کادر را خالی بگذار.</div>
  <div class="sales-bot-panel-section"><div class="section-title">پیام‌ها و معرفی بات در تلگرام</div><p class="small">این متن‌ها در صفحه معرفی ربات و هنگام شروع گفت‌وگو نمایش داده می‌شوند. متغیر <code dir="ltr">{name}</code> با نام مشتری و <code dir="ltr">{bot_name}</code> با نام نمایشی بات جایگزین می‌شود. منوی فرمان‌های تلگرام نیز پس از ذخیره و اتصال به‌روز می‌شود.</p><div class="fields sales-bot-copy-fields">
    <label class="field sales-bot-payment-field" for="salesBotDisplayName"><span>نام نمایشی بات در تلگرام</span><input id="salesBotDisplayName" maxlength="64" dir="auto" autocomplete="off" placeholder="مثلاً AbyssTunnel"><small>این نام در عنوان خود بات، معرفی تلگرام و پیام خوش‌آمد استفاده می‌شود؛ نام کاربری @ ربات جداست و از BotFather می‌آید.</small></label>
    <label class="field" for="salesBotDescription"><span>توضیحات اصلی بات · حداکثر ۵۱۲ نویسه</span><textarea id="salesBotDescription" rows="5" maxlength="512" placeholder="توضیح کوتاه و روشن درباره خرید، کیف پول و پشتیبانی"></textarea></label>
    <label class="field" for="salesBotShortDescription"><span>توضیح کوتاه پروفایل · حداکثر ۱۲۰ نویسه</span><input id="salesBotShortDescription" maxlength="120" placeholder="خرید سرویس، کیف پول، اشتراک و پشتیبانی"></label>
    <label class="field sales-bot-payment-field" for="salesBotWelcomeMessage"><span>پیام خوش‌آمدگویی پس از /start</span><textarea id="salesBotWelcomeMessage" rows="6" maxlength="2000" placeholder="سلام {name} 👋&#10;به فروشگاه سرویس خوش آمدی."></textarea><small>برای نمایش نام مشتری از <code dir="ltr">{name}</code> و نام نمایشی ربات از <code dir="ltr">{bot_name}</code> استفاده کن.</small></label>
  </div></div>
  <div class="sales-bot-panel-section"><div class="section-title">منوی مشتری و سوالات متداول</div><p class="small">عنوان دکمه‌های منوی پایین بات را خودت تعیین کن. این عنوان‌ها در تلگرام نمایش داده می‌شوند و مشتری با زدن هر دکمه همان بخش را باز می‌کند. برای راهنمایی دکمهٔ FAQ یا فرمان <code dir="ltr">/faq</code> را بفرست.</p><div class="fields sales-bot-copy-fields sales-bot-menu-fields">
    <label class="field" for="salesBotMenuBuy"><span>عنوان دکمهٔ خرید سرویس</span><input id="salesBotMenuBuy" maxlength="64" placeholder="🛒 خرید سرویس"></label>
    <label class="field" for="salesBotMenuServices"><span>عنوان دکمهٔ سرویس‌های من</span><input id="salesBotMenuServices" maxlength="64" placeholder="📦 سرویس‌های من"></label>
    <label class="field" for="salesBotMenuWallet"><span>عنوان دکمهٔ کیف پول</span><input id="salesBotMenuWallet" maxlength="64" placeholder="💳 کیف پول"></label>
    <label class="field" for="salesBotMenuReferral"><span>عنوان دکمهٔ دعوت دوستان</span><input id="salesBotMenuReferral" maxlength="64" placeholder="👥 دعوت دوستان"></label>
    <label class="field" for="salesBotMenuSupport"><span>عنوان دکمهٔ پشتیبانی</span><input id="salesBotMenuSupport" maxlength="64" placeholder="🆘 پشتیبانی"></label>
    <label class="field" for="salesBotMenuFaq"><span>عنوان دکمهٔ راهنما / FAQ</span><input id="salesBotMenuFaq" maxlength="64" placeholder="❓ راهنما و سوالات متداول"></label>
    <label class="field sales-bot-payment-field" for="salesBotFaqText"><span>متن راهنما و سوالات متداول مشتری · حداکثر ۴۰۰۰ نویسه</span><textarea id="salesBotFaqText" rows="10" maxlength="4000" placeholder="توضیح خرید، کیف پول، سرویس‌ها، QR، تمدید، دعوت دوستان و پشتیبانی"></textarea><small>این متن با دکمهٔ FAQ، فرمان <code dir="ltr">/faq</code> و <code dir="ltr">/help</code> برای مشتری ارسال می‌شود.</small></label>
  </div></div>
  <div class="section-title" style="margin-top:22px">طرح‌های فروش</div>
  <div class="small">حجم، اعتبار و قیمت باید عدد صحیح باشند. شناسه هر طرح برای تشخیص دکمه‌های خرید ساخته می‌شود.</div>
  <div id="salesBotPlans" class="sales-bot-plans"><div class="small">در حال دریافت طرح‌ها…</div></div>
  <div class="tools sales-bot-plan-actions" style="margin-top:10px"><button id="salesBotPlanAddButton" class="primary sales-bot-add-plan" type="button" onclick="addSalesBotPlan()">افزودن طرح +</button></div>
  <div class="section-title" style="margin-top:22px">رسیدهای پرداخت</div>
  <div class="small">تأیید یا رد رسید از دکمه‌های پیام ارسالی به مدیر در خود تلگرام انجام می‌شود؛ این قسمت وضعیت درخواست‌ها را در پنل نمایش می‌دهد.</div>
  <div class="tools sales-bot-payment-actions" style="margin-top:10px"><button type="button" class="sales-bot-refresh-payments" onclick="loadSalesBotPayments()">به‌روزرسانی رسیدها</button></div>
  <div id="salesBotPayments" class="sales-bot-payments"><div class="small">در انتظار دریافت رسیدها…</div></div>
</section>
<section id="panelHealthCard" class="card" data-section-page="dashboard"><div class="section-title">وضعیت سرویس‌ها</div><div id="status" class="small">در حال بررسی اتصال داشبورد…</div><div class="dashboard-component-list" id="dashboardComponentStatus"><div class="small">در حال دریافت وضعیت Nginx، Xray، Database و Panel…</div></div></section><section id="dashboardQuickCard" class="card" data-section-page="dashboard"><div class="section-title" data-i18n="quickDetails">جزئیات سریع</div><div id="dashboardQuickDetails" class="quick-detail-list" role="list" aria-label="جزئیات سریع"><div class="quick-detail-row" role="listitem"><span class="quick-detail-copy"><span class="small" data-quick-label="latestService">آخرین سرویس ساخته‌شده</span><small class="quick-detail-meta">در انتظار دریافت اطلاعات…</small></span><strong>—</strong></div><div class="quick-detail-row" role="listitem"><span class="quick-detail-copy"><span class="small" data-quick-label="latestPanelChange">آخرین تغییر پنل</span><small class="quick-detail-meta">در انتظار دریافت اطلاعات…</small></span><strong>—</strong></div><div class="quick-detail-row" role="listitem"><span class="quick-detail-copy"><span class="small" data-quick-label="latestBackup">آخرین پشتیبان</span><small class="quick-detail-meta">در انتظار دریافت اطلاعات…</small></span><strong>—</strong></div></div><div class="dashboard-quick-actions" aria-label="اقدامات سریع"><button type="button" onclick="showSection('create')"><span aria-hidden="true">＋</span><span><b>ساخت سرویس</b><small>افزودن کانفیگ جدید</small></span></button><button type="button" onclick="showSection('clients')"><span aria-hidden="true">▤</span><span><b>مدیریت کاربران</b><small>مشاهده و کپی اشتراک</small></span></button><button type="button" onclick="showSection('diagnostics')"><span aria-hidden="true">⌁</span><span><b>عیب‌یابی</b><small>بررسی وضعیت اتصال</small></span></button><button type="button" onclick="showSection('dashboard');document.getElementById('dashboardResourceGauges')?.scrollIntoView({behavior:'smooth',block:'center'})"><span aria-hidden="true">↗</span><span><b>پایش زنده</b><small>مصرف و منابع سرور</small></span></button></div><div id="dashboardActionStatus" class="dashboard-action-status" role="status" aria-live="polite"></div><div id="dashboardStatusAccessible" class="quick-detail-list dashboard-status-sr-only" role="status" aria-live="polite"><div class="quick-detail-row"><span class="small">وضعیت Xray</span><strong>در حال بررسی</strong></div><div class="quick-detail-row"><span class="small">کاربران فعال</span><strong>در انتظار اطلاعات</strong></div></div><div id="recentActivityList" class="report-events" hidden aria-hidden="true"><div class="small">در انتظار دریافت اطلاعات…</div></div></section>
<section id="dashboardActivityCard" class="card" data-section-page="dashboard" aria-labelledby="dashboardActivityTitle"><div class="dashboard-activity-head"><div><div class="section-title" id="dashboardActivityTitle">فعالیت‌های اخیر</div><div class="small">آخرین تغییرات ثبت‌شده در پنل</div></div><button type="button" class="dashboard-activity-more" onclick="showSection('events')">مشاهده همه رویدادها ↗</button></div><div id="dashboardActivityList" class="dashboard-activity-grid" role="list" aria-live="polite"><div class="dashboard-activity-empty">در انتظار دریافت رویدادها…</div></div></section><section class="card" data-section-page="events"><div class="section-title" data-i18n="events">رویدادهای اخیر</div><div id="events"></div></section></div></main><dialog id="subDialog"><div class="modal-top"><div><h2 data-i18n="subTitle">مدیریت لینک اشتراک</h2><div id="subClientName" class="small"></div></div><button onclick="closeSub()" aria-label="بستن">✕</button></div><div class="sub-layout"><div><div class="sub-field"><label for="pageUrl">لینک واحد اشتراک (مرورگر + برنامهٔ سازگار)</label><input id="pageUrl" readonly></div><div class="sub-buttons"><button class="primary" onclick="copyField('pageUrl',this)" aria-label="کپی لینک واحد اشتراک">کپی لینک</button><span id="copyStatus" class="small" aria-live="polite"></span><a class="button-link" id="openPage" target="_blank" rel="noopener">باز کردن صفحه اشتراک</a></div><p class="small">برای برنامهٔ سازگار هم همین لینک را وارد کن؛ حجم و زمان از هدر استاندارد اشتراک به برنامه‌های سازگار ارسال می‌شود.</p></div><div><img id="subQr" class="qr-preview" alt="QR code" width="170" height="170"><div class="small" style="text-align:center" data-i18n="qrHint">برای واردکردن سریع، QR را اسکن کن.</div></div></div></dialog><dialog id="profilesDialog"><div class="modal-top"><div><h2>پروفایل‌های این سرویس</h2><div id="profilesClientName" class="small"></div></div><button onclick="document.getElementById('profilesDialog').close()" aria-label="بستن">✕</button></div><div class="small">چند پروفایل را هم‌زمان فعال کن. پروفایل خاموش در تنظیمات اصلی قابل انتخاب نیست.</div><div id="editClientProfileChoices" class="profile-grid"></div><div class="tools" style="margin-top:16px"><button class="primary" onclick="saveClientProfiles()">ذخیرهٔ پروفایل‌ها</button><button onclick="document.getElementById('profilesDialog').close()">انصراف</button></div></dialog><dialog id="panelHelpDialog"><div class="modal-top"><div><h2>راهنمای پنل</h2><div class="small">راهنمای سریع بخش‌های اصلی</div></div><button type="button" onclick="document.getElementById('panelHelpDialog').close()" aria-label="بستن">✕</button></div><div class="help-dialog-grid"><article><b>کاربران</b><p class="small">مشاهده و جست‌وجوی سرویس‌ها، وضعیت مصرف و لینک اشتراک.</p></article><article><b>ساخت سرویس</b><p class="small">نام، مدت، حجم و پروفایل‌های فعال را انتخاب کن.</p></article><article><b>سرورها و پروتکل‌ها</b><p class="small">وضعیت واقعی همین استقرار و پروفایل‌های موجود را ببین.</p></article><article><b>گزارش‌ها</b><p class="small">خطاهای پیکربندی و مسیرهای داخلی را بررسی کن. پاسخ مسیر وب به‌تنهایی اتصال واقعی کاربر را ثابت نمی‌کند.</p></article><article><b>اشتراک</b><p class="small">از جزئیات هر سرویس، لینک اشتراک و QR Code را باز یا کپی کن.</p></article></div></dialog><dialog id="telegramSupportDialog" class="telegram-support-dialog" aria-labelledby="telegramSupportTitle" aria-describedby="telegramSupportDescription">
<div class="telegram-support-symbol" aria-hidden="true">✦</div>
<h2 id="telegramSupportTitle">همراه ما باش</h2>
<p id="telegramSupportDescription">برای حمایت از ادامه‌ی توسعه و همراهی با ما، می‌تونی به کانال تلگرام AbyssTunnel بپیوندی. از همراهی‌ات ممنونیم.</p>
<div class="telegram-support-actions">
<a class="telegram-support-join" href="https://t.me/AbyssTunnel" target="_blank" rel="noopener noreferrer" onclick="dismissTelegramSupport('joined')">عضویت در کانال تلگرام</a>
<button type="button" class="telegram-support-dismiss" onclick="dismissTelegramSupport('skipped')">رد کردن</button>
</div>
<div id="telegramSupportStatus" class="telegram-support-status" role="status" aria-live="polite"></div>
</dialog>
<script src="/dashboard.js?v=telegram-prompt-roles-reopen1" defer></script></body></html>'''

DASH_JS=r'''let csrf='',allClients=[],latestOverview=null,lang=localStorage.getItem('abyss-lang')||'fa';
const words={
fa:{tagline:'داشبورد مدیریتی خصوصی',quickDetails:'جزئیات سریع',latestService:'آخرین سرویس ساخته‌شده',latestPanelChange:'آخرین تغییر پنل',latestBackup:'آخرین پشتیبان',notRecorded:'در رویدادهای اخیر ثبت نشده',noneRecorded:'ثبت نشده',quickProfileChange:'پروفایل‌های اتصال به‌روزرسانی شدند',quickServiceChange:'تنظیمات سرویس به‌روزرسانی شد',quickAccountChange:'اطلاعات حساب به‌روزرسانی شد',quickAccountCreate:'حساب جدید ساخته شد',quickApiKeyChange:'کلید API تغییر کرد',quickConfigChange:'تنظیمات پنل تغییر کرد',quickBackupReady:'نسخهٔ پشتیبان آماده شد',quickBackupRestored:'بازیابی پشتیبان انجام شد',changePassword:'تغییر رمز عبور',refresh:'به‌روزرسانی',logout:'خروج',total:'کل کاربران',active:'کاربران فعال',xray:'وضعیت Xray',clients:'مدیریت کاربران',clientHelp:'ساخت سرویس، کنترل دسترسی و مدیریت لینک اشتراک',search:'جست‌وجوی نام یا شناسه…',name:'نام کاربر',days:'مدت (روز، اختیاری)',quota:'حجم (GB، اختیاری)',note:'یادداشت (اختیاری)',optional:'خالی گذاشتن مدت و حجم یعنی نامحدود.',create:'+ ساخت کاربر',events:'رویدادهای اخیر',settings:'تنظیمات اتصال',settingsHelp:'پروفایل‌های قابل ارائه در اشتراک و Xray را فعال یا غیرفعال کن.',profileWs:'WebSocket',profileUpgrade:'HTTPUpgrade',profileXhttpAuto:'XHTTP · auto',profileXhttpPacket:'XHTTP · packet-up',online:'فعال',starting:'در حال راه‌اندازی',notInstalled:'نصب نیست',paused:'متوقف',used:'مصرف‌شده',unlimited:'نامحدود',expires:'انقضا',noExpiry:'بدون انقضا',subscription:'لینک اشتراک',copy:'کپی لینک',edit:'ویرایش',resetUsage:'ریست مصرف',subTitle:'مدیریت لینک اشتراک',sharePage:'صفحه اشتراک برای کاربر',rawSubscription:'لینک خام اشتراک برای کلاینت',copyPage:'کپی لینک صفحه',copiedPage:'لینک صفحه کپی شد.',copyRaw:'کپی لینک خام',openPage:'باز کردن صفحه',qrHint:'برای واردکردن سریع، QR را اسکن کن.',editName:'نام کاربر:',editNote:'یادداشت:',editDays:'مدت از امروز به روز (خالی = نامحدود):',editQuota:'حجم GB (خالی = نامحدود):',editSuccess:'مشخصات کاربر به‌روزرسانی شد.',resetConfirm:'مصرف ثبت‌شده این کاربر صفر شود؟',resetSuccess:'مصرف کاربر صفر شد.',pause:'توقف',enable:'فعال‌سازی',revoke:'حذف',noClients:'کاربری ثبت نشده است.',noResults:'موردی پیدا نشد.',connected:'اتصال داشبورد برقرار است.',apiError:'خطای API داشبورد: ',confirmRevoke:'این کاربر و دسترسی او حذف شود؟',copied:'لینک اشتراک کپی شد.',copyFail:'کپی خودکار ممکن نبود؛ لینک را کپی کن:',currentPassword:'رمز عبور فعلی:',newPassword:'رمز جدید (حداقل ۱۴ نویسه و شامل حرف و عدد):',passwordChanged:'رمز عبور تغییر کرد.',passwordRule:'رمز باید حداقل ۱۴ نویسه و شامل حروف و اعداد باشد.',createError:'ساخت کاربر ناموفق بود: ',changeError:'تغییر رمز ناموفق بود: ',xrayError:'آفلاین',subscriptionError:'دریافت لینک ناموفق بود: '},
en:{tagline:'PRIVATE CONTROL CENTER',quickDetails:'Quick details',latestService:'Latest service created',latestPanelChange:'Latest panel change',latestBackup:'Latest backup',notRecorded:'Not found in recent events',noneRecorded:'Not recorded',quickProfileChange:'Connection profiles were updated',quickServiceChange:'Service settings were updated',quickAccountChange:'Account details were updated',quickAccountCreate:'A new account was created',quickApiKeyChange:'An API key was changed',quickConfigChange:'Panel settings changed',quickBackupReady:'A database backup is ready',quickBackupRestored:'A database backup was restored',changePassword:'Change password',refresh:'Refresh',logout:'Sign out',total:'Total clients',active:'Active clients',xray:'Xray status',clients:'Client management',clientHelp:'Create services, control access and manage subscription links',search:'Search by name or ID…',name:'Client name',days:'Duration (days, optional)',quota:'Quota (GB, optional)',note:'Note (optional)',optional:'Leave duration and quota empty for unlimited access.',create:'+ Create client',events:'Recent events',settings:'Connection settings',settingsHelp:'Enable or disable the profiles available in Xray and client subscriptions.',profileWs:'WebSocket',profileUpgrade:'HTTPUpgrade',profileXhttpAuto:'XHTTP · auto',profileXhttpPacket:'XHTTP · packet-up',online:'Online',starting:'Starting',notInstalled:'Not installed',paused:'Paused',used:'Used',unlimited:'Unlimited',expires:'Expires',noExpiry:'No expiry',subscription:'Subscription',copy:'Copy link',edit:'Edit',resetUsage:'Reset usage',subTitle:'Subscription links',sharePage:'Share page for the client',rawSubscription:'Raw subscription URL for clients',copyPage:'Copy page link',copiedPage:'Page link copied.',copyRaw:'Copy raw link',openPage:'Open page',qrHint:'Scan the QR code to import quickly.',editName:'Client name:',editNote:'Note:',editDays:'Duration from today in days (blank = unlimited):',editQuota:'Quota in GB (blank = unlimited):',editSuccess:'Client details updated.',resetConfirm:'Reset this client’s recorded usage to zero?',resetSuccess:'Client usage reset to zero.',pause:'Pause',enable:'Enable',revoke:'Revoke',noClients:'No clients yet.',noResults:'No matches found.',connected:'Dashboard connected successfully.',apiError:'Dashboard API error: ',confirmRevoke:'Revoke this client and remove access?',copied:'Subscription link copied.',copyFail:'Could not copy automatically. Copy this URL:',currentPassword:'Current password:',newPassword:'New password (14+ characters, letters and numbers):',passwordChanged:'Password changed.',passwordRule:'Password must be at least 14 characters and include letters and numbers.',createError:'Could not create client: ',changeError:'Could not change password: ',xrayError:'Offline',subscriptionError:'Could not get subscription: '}
};
function tr(k){return (words[lang]||words.fa)[k]||k}
function applyLanguage(){document.documentElement.lang=lang;document.documentElement.dir=lang==='fa'?'rtl':'ltr';document.querySelectorAll('[data-i18n]').forEach(el=>el.textContent=tr(el.dataset.i18n));document.querySelectorAll('[data-i18n-placeholder]').forEach(el=>el.placeholder=tr(el.dataset.i18nPlaceholder));const langBtn=document.getElementById('langBtn');if(langBtn)langBtn.textContent=lang==='fa'?'English':'فارسی';const status=document.getElementById('status');if(status)status.textContent=tr('connected');renderClients();renderDashboardQuickDetails()}
function toggleLanguage(){lang=lang==='fa'?'en':'fa';localStorage.setItem('abyss-lang',lang);applyLanguage()}
async function api(u,o={}){const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),20000);try{const r=await fetch(u,{...o,headers:{...(o.headers||{}),'Content-Type':'application/json','X-CSRF-Token':csrf},signal:controller.signal}),d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.detail||'Request failed');return d}catch(e){if(controller.signal.aborted)throw Error('درخواست API پس از ۲۰ ثانیه پاسخ نداد.');throw e}finally{clearTimeout(timeout)}}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function renderDashboardQuickDetails(data=latestOverview){
 const host=document.getElementById('dashboardQuickDetails');
 if(!host)return;
 const events=Array.isArray(data?.events)?data.events:[];
 const clients=Array.isArray(data?.clients)?data.clients:[];
 let latestClient=null,latestClientAt=-Infinity;
 for(const client of clients){
  const parsed=Date.parse(client.created_at||'');
  const createdAt=Number.isFinite(parsed)?parsed:-Infinity;
  if(!latestClient||createdAt>latestClientAt){latestClient=client;latestClientAt=createdAt}
 }
 const panelChange=events.find(e=>/Updated enabled connection profiles|Updated panel account |Updated client |Account password changed|Created panel account |Created reseller |Created bot API key |Revoked bot API key /i.test(String(e.message||'')))||null;
 const backup=events.find(e=>/Administrator created a database backup|Administrator downloaded a database backup|Database restore completed|Administrator restored a panel database backup/i.test(String(e.message||'')))||null;
 const when=value=>value?String(value).replace('T',' ').slice(0,16):tr('notRecorded');
 const eventTitle=(event,kind)=>{
  if(!event)return tr('notRecorded');
  const message=String(event.message||'');
  if(kind==='backup')return /restore/i.test(message)?tr('quickBackupRestored'):tr('quickBackupReady');
  if(/Updated enabled connection profiles/i.test(message))return tr('quickProfileChange');
  if(/Updated client /i.test(message))return tr('quickServiceChange');
  if(/Updated panel account |Account password changed/i.test(message))return tr('quickAccountChange');
  if(/Created panel account |Created reseller /i.test(message))return tr('quickAccountCreate');
  if(/bot API key/i.test(message))return tr('quickApiKeyChange');
  return tr('quickConfigChange');
 };
 const rows=[
  {key:'latestService',value:latestClient?.name||tr('noneRecorded'),meta:latestClient?when(latestClient.created_at):tr('noneRecorded')},
  {key:'latestPanelChange',value:eventTitle(panelChange,'change'),meta:when(panelChange?.at)},
  {key:'latestBackup',value:eventTitle(backup,'backup'),meta:when(backup?.at)}
 ];
 host.innerHTML=rows.map(row=>'<div class="quick-detail-row" role="listitem"><span class="quick-detail-copy"><span class="small">'+esc(tr(row.key))+'</span><small class="quick-detail-meta">'+esc(row.meta)+'</small></span><strong>'+esc(row.value)+'</strong></div>').join('');
}
let clientSearchTimer=0;
function scheduleClientRender(){
 if(clientSearchTimer)clearTimeout(clientSearchTimer);
 clientSearchTimer=setTimeout(()=>{clientSearchTimer=0;renderClients()},90);
}
function renderClients(){
 const term=(document.getElementById('search')?.value||'').trim().toLowerCase();
 const rows=allClients.filter(c=>(c.name+' '+c.id+' '+(c.note||'')).toLowerCase().includes(term));
 const pageSize=6;
 if(window.clientSearchTerm!==term){window.clientPage=1;window.clientSearchTerm=term;window.selectedClientId=null;}
 const selectedMatch=rows.find(c=>c.id===window.selectedClientId)||null;
 const pageCount=Math.max(1,Math.ceil(rows.length/pageSize));
 window.clientPage=Math.max(1,Math.min(pageCount,Number(window.clientPage)||1));
 if(selectedMatch)window.clientPage=Math.floor(rows.findIndex(c=>c.id===selectedMatch.id)/pageSize)+1;
 const pageRows=rows.slice((window.clientPage-1)*pageSize,window.clientPage*pageSize);
 const selected=pageRows.find(c=>c.id===window.selectedClientId)||pageRows[0]||null;
 window.selectedClientId=selected?selected.id:null;
 const host=document.getElementById('clients');
 if(host){
  host.innerHTML=rows.length?'<div class="clients-table-scroll"><table class="clients-table"><thead><tr><th>نام کاربر</th><th>وضعیت</th><th>مصرف / حجم</th><th>اعتبار</th><th>عملیات</th></tr></thead><tbody>'+pageRows.map(c=>'<tr class="'+(selected&&selected.id===c.id?'selected':'')+'" onclick="showClientDetails(\''+c.id+'\')"><td><div class="client-table-name">'+esc(c.name)+'</div><small>'+esc(c.id.slice(0,8))+'</small></td><td><span class="client-status '+(c.enabled?'good':'paused')+'">'+(c.enabled?'فعال':'متوقف')+'</span></td><td><strong><bdi dir="ltr">'+ (Number(c.used_bytes||0)/1073741824).toFixed(2)+' GB</bdi></strong><small>از <bdi dir="ltr">'+(c.quota_bytes===null?'نامحدود':(c.quota_bytes/1073741824).toFixed(2)+' GB')+'</bdi></small></td><td>'+(c.expires_at?esc(String(c.expires_at).slice(0,10)):'بدون انقضا')+'</td><td><div class="actions"><button class="client-action client-action-copy" title="کپی لینک اشتراک" aria-label="کپی لینک اشتراک" onclick="event.stopPropagation();copyClientSub(\''+c.id+'\',this)"><span aria-hidden="true">⧉</span><span>کپی ساب</span></button><button class="client-action" title="باز کردن جزئیات اشتراک" aria-label="جزئیات اشتراک" onclick="event.stopPropagation();sub(\''+c.id+'\')"><span aria-hidden="true">↗</span><span>اشتراک</span></button><button class="client-action client-action-qr" title="نمایش QR اشتراک" aria-label="نمایش QR اشتراک" onclick="event.stopPropagation();sub(\''+c.id+'\')"><span aria-hidden="true">▦</span><span>QR</span></button><button class="client-action" title="ویرایش سرویس" aria-label="ویرایش سرویس" onclick="event.stopPropagation();editClient(\''+c.id+'\')"><span aria-hidden="true">✎</span><span>ویرایش</span></button><button class="client-action" title="تغییر پروفایل‌های این سرویس" aria-label="پروفایل‌ها" onclick="event.stopPropagation();editClientProfiles(\''+c.id+'\')"><span aria-hidden="true">⚙</span><span>پروفایل</span></button><button class="client-action" title="صفرکردن مصرف" aria-label="صفرکردن مصرف" onclick="event.stopPropagation();resetUsage(\''+c.id+'\')"><span aria-hidden="true">↺</span><span>ریست حجم</span></button><button class="client-action" title="'+(c.enabled?'توقف سرویس':'فعال‌سازی سرویس')+'" aria-label="'+(c.enabled?'توقف سرویس':'فعال‌سازی سرویس')+'" onclick="event.stopPropagation();toggle(\''+c.id+'\','+(!c.enabled)+')"><span aria-hidden="true">'+(c.enabled?'Ⅱ':'▶')+'</span><span>'+(c.enabled?'توقف':'فعال‌سازی')+'</span></button><button class="client-action danger" title="حذف سرویس" aria-label="حذف سرویس" onclick="event.stopPropagation();revoke(\''+c.id+'\')"><span aria-hidden="true">⌫</span><span>حذف</span></button></div></td></tr>').join('')+'</tbody></table></div><div class="client-pagination"><span>نمایش '+(((window.clientPage-1)*pageSize)+1)+' تا '+Math.min(window.clientPage*pageSize,rows.length)+' از '+rows.length+' کاربر</span><div><button type="button" '+(window.clientPage<=1?'disabled':'')+' onclick="setClientPage(-1)" aria-label="صفحه قبل">‹</button><span>صفحه '+window.clientPage+' از '+pageCount+'</span><button type="button" '+(window.clientPage>=pageCount?'disabled':'')+' onclick="setClientPage(1)" aria-label="صفحه بعد">›</button></div></div>':(allClients.length?(term?'<p class="small">'+tr('noResults')+'</p>':''):'<p class="small">'+tr('noClients')+'</p>');
 }
 const panel=document.getElementById('clientDetailsPanel');
 if(panel){
  if(!selected){panel.innerHTML='<div class="small">برای مشاهده جزئیات، نام کاربر را جست‌وجو یا انتخاب کن.</div>';return}
  const quota=selected.quota_bytes===null?'نامحدود':'<bdi dir="ltr">'+(selected.quota_bytes/1073741824).toFixed(2)+' GB</bdi>';
  const used='<bdi dir="ltr">'+(Number(selected.used_bytes||0)/1073741824).toFixed(3)+' GB</bdi>';
  const expires=selected.expires_at?esc(String(selected.expires_at).replace('T',' ').slice(0,16)):'بدون انقضا';
  panel.innerHTML='<div class="client-detail-head"><div class="client-detail-avatar">'+esc(String(selected.name||'?').slice(0,1).toUpperCase())+'</div><div><b>'+esc(selected.name)+'</b><div class="small">'+esc(selected.id.slice(0,12))+'</div></div><span class="client-status '+(selected.enabled?'good':'paused')+'">'+(selected.enabled?'فعال':'متوقف')+'</span></div><div class="client-detail-list"><div><span>وضعیت</span><b>'+(selected.enabled?'فعال':'متوقف')+'</b></div><div><span>مصرف ثبت‌شده</span><b>'+used+'</b></div><div><span>حجم کل</span><b>'+quota+'</b></div><div><span>تاریخ انقضا</span><b>'+expires+'</b></div><div><span>یادداشت</span><b>'+esc(selected.note||'—')+'</b></div></div><div class="client-detail-actions"><button type="button" onclick="sub(\''+selected.id+'\')">لینک اشتراک</button><button type="button" onclick="editClient(\''+selected.id+'\')">ویرایش سرویس</button><button type="button" onclick="editClientProfiles(\''+selected.id+'\')">پروفایل‌ها</button><button type="button" onclick="toggle(\''+selected.id+'\','+(!selected.enabled)+')">'+(selected.enabled?'توقف سرویس':'فعال‌سازی')+'</button></div>';
 }
}
function showClientDetails(id){window.selectedClientId=id;renderClients()}
function setClientPage(delta){const term=(document.getElementById('search')?.value||'').trim().toLowerCase();const count=allClients.filter(c=>(c.name+' '+c.id+' '+(c.note||'')).toLowerCase().includes(term)).length;const max=Math.max(1,Math.ceil(count/6));window.clientPage=Math.max(1,Math.min(max,(Number(window.clientPage)||1)+Number(delta||0)));window.selectedClientId=null;renderClients()}
async function copyClientSub(id,button){const before=button.innerHTML;try{const d=await api('/api/clients/'+id+'/subscription');const url=d.subscription_url||d.url||d.page_url;await navigator.clipboard.writeText(url);button.classList.add('copied');button.innerHTML='✓';button.title='کپی شد';setTimeout(()=>{button.classList.remove('copied');button.innerHTML=before;button.title='کپی لینک اشتراک'},1200)}catch(e){if(e.name==='NotAllowedError'){sub(id)}else alert(tr('subscriptionError')+e.message)}}
function renderSettings(profiles){
 const labels={ws:'profileWs',httpupgrade:'profileUpgrade',xhttp_auto:'profileXhttpAuto',xhttp_packet_up:'profileXhttpPacket'};
 document.getElementById('profileSettings').innerHTML=(profiles||[]).map(p=>'<article class="profile-setting"><label><input type="checkbox" data-profile="'+esc(p.key)+'" '+(p.enabled?'checked':'')+' onchange="setProfile(this.dataset.profile,this.checked)"><span>'+esc(tr(labels[p.key]||p.label))+'</span></label></article>').join('');
}

function renderProtocolCatalog(profiles){
 const el=document.getElementById('protocolCatalog');if(!el)return;
 const rows=profiles||[];
 el.innerHTML=rows.length?'<div class="protocol-table-scroll"><table class="protocol-table"><thead><tr><th>نام پروفایل</th><th>پروتکل</th><th>نوع اتصال / مسیر</th><th>پورت</th><th>وضعیت</th><th>عملیات</th></tr></thead><tbody>'+rows.map(p=>'<tr><td><b>'+esc(p.label)+'</b><small>'+esc(p.key)+'</small>'+(p.experimental?'<small class="experimental-label">آزمایشی · پیش‌فرض خاموش</small>':'')+'</td><td><strong>'+esc(p.protocol||'VLESS')+'</strong></td><td>'+esc(p.network||'—')+'<small>'+esc(p.path||'—')+(p.mode?' · '+esc(p.mode):'')+'</small></td><td>'+esc(p.port??'—')+'</td><td><span class="state-chip '+(p.enabled?'good':'neutral')+'">'+(p.enabled?'فعال':'خاموش')+'</span></td><td><label class="protocol-table-toggle"><input type="checkbox" '+(p.enabled?'checked':'')+' onchange="setProfile(\''+esc(p.key)+'\',this.checked)" aria-label="فعال یا خاموش کردن '+esc(p.label)+'"><span>فعال در Xray</span></label></td></tr>').join('')+'</tbody></table></div>':'<div class="small">پروفایلی در دسترس نیست.</div>';
}
async function loadProtocolCatalog(){try{const d=await api('/api/settings');renderProtocolCatalog(d.profiles||[])}catch(e){const el=document.getElementById('protocolCatalog');if(el)el.innerHTML='<div class="report-issue bad">دریافت پروفایل‌ها ناموفق بود: '+esc(e.message)+'</div>'}}
async function loadServerStatus(){const host=document.getElementById('serverHost'),grid=document.getElementById('serverStatusGrid'),overall=document.getElementById('serverOverall'),note=document.getElementById('serverStatusNote');if(host)host.textContent=location.host||'—';if(grid)grid.innerHTML='<article class="server-state"><div class="small">در حال بررسی اجزا…</div></article>';try{const [d,m]=await Promise.all([api('/api/system/diagnostics'),api('/api/system/metrics')]);const items=[{title:'پنل مدیریت',value:'در دسترس',ok:true,note:'درخواست احراز هویت‌شده پاسخ داد.'},{title:'Xray',value:d.xray_running?'در حال اجرا':d.xray_installed?'متوقف':'نصب‌نشده',ok:d.xray_running,note:d.xray_installed?'وضعیت پردازش Xray همین سرویس.':'باینری Xray در این کانتینر پیدا نشد.'},{title:'پیکربندی Xray',value:d.config_test?.ok?'معتبر':'نیازمند بررسی',ok:!!d.config_test?.ok,note:d.config_test?.ok?'پیکربندی Xray با موفقیت اعتبارسنجی شد.':String(d.config_test?.detail||'نتیجهٔ اعتبارسنجی در دسترس نیست.').slice(0,180)},{title:'Nginx',value:d.nginx_installed?(d.nginx_ok?'پیکربندی معتبر':'دارای خطا'):'مشخص نیست',ok:d.nginx_installed?!!d.nginx_ok:null,note:d.nginx_installed?(d.nginx_error||'نتیجهٔ آزمون nginx -t.'):'Nginx از مسیر بررسی این کانتینر شناسایی نشد.'},{title:'پایگاه‌داده',value:'قابل‌دسترسی',ok:true,note:'داده‌های وضعیت از API احراز هویت‌شده خوانده شدند.'},{title:'فضای ذخیره‌سازی',value:m.current?.disk_used_percent==null?'نامشخص':'دیسک قابل‌اندازه‌گیری',ok:m.current?.disk_used_percent!=null,note:m.current?.disk_used_percent==null?'آمار دیسک ارائه نشد.':'مصرف دیسک کانتینر: '+m.current.disk_used_percent+'%'}];if(grid)grid.innerHTML=items.map(x=>'<article class="server-state"><div class="state-title"><span>'+esc(x.title)+'</span><span class="state-chip '+(x.ok===true?'good':x.ok===false?'bad':'neutral')+'">'+(x.ok===true?'سالم':x.ok===false?'بررسی لازم':'نامشخص')+'</span></div><strong>'+esc(x.value)+'</strong><div class="small">'+esc(x.note)+'</div></article>').join('');const table=document.getElementById('serverTableBody');if(table)table.innerHTML='<tr><td>سرور جاری</td><td>'+esc(location.host||'—')+'</td><td><span class="state-chip '+(d.xray_running?'good':'bad')+'">'+(d.xray_running?'فعال':'متوقف')+'</span></td><td><span class="state-chip '+(d.ok?'good':'bad')+'">'+(d.ok?'سالم':'بررسی لازم')+'</span></td><td><button type="button" onclick="loadServerStatus()">بررسی مجدد</button></td></tr>';const pass=items.filter(x=>x.ok===true).length;if(overall){overall.className='state-chip '+(items.some(x=>x.ok===false)?'bad':'good');overall.textContent=pass+' از '+items.length+' بررسی موفق'}if(note)note.textContent=(d.note||'')+' · این گزارش وضعیت محلی همین استقرار است و اتصال واقعی از شبکهٔ کاربر را تأیید نمی‌کند.'}catch(e){if(grid)grid.innerHTML='<div class="report-issue bad">گرفتن وضعیت سرور ناموفق بود: '+esc(e.message)+'</div>';if(overall){overall.className='state-chip bad';overall.textContent='بررسی ناموفق'}if(note)note.textContent='پاسخ وضعیت سرور در دسترس نیست: '+e.message}}
async function loadDashboardHealth(){const el=document.getElementById('dashboardComponentStatus');if(!el)return;try{const d=await api('/api/system/health');const items=[{label:'Nginx',ok:d.nginx_installed?!!d.nginx_ok:null,value:d.nginx_installed?(d.nginx_ok?'فعال':'خطا'):'نامشخص'},{label:'Xray',ok:!!d.xray_running,value:d.xray_running?'فعال':d.xray_installed?'متوقف':'نصب‌نشده'},{label:'Database',ok:true,value:'قابل‌دسترسی'},{label:'Panel',ok:true,value:'فعال'}];el.innerHTML=items.map(x=>'<div class="dashboard-component"><span>'+esc(x.label)+'</span><span class="component-state '+(x.ok===true?'good':x.ok===false?'bad':'')+'">'+esc(x.value)+'</span></div>').join('')}catch(e){el.innerHTML='<div class="report-issue bad">دریافت وضعیت سرویس‌ها ناموفق بود: '+esc(e.message)+'</div>'}}
async function loadReports(){const summary=document.getElementById('reportSummary'),issues=document.getElementById('reportIssues'),profiles=document.getElementById('reportProfiles'),events=document.getElementById('reportEvents');if(summary)summary.textContent='در حال اجرای بررسی‌های واقعی…';try{const [d,o]=await Promise.all([api('/api/system/diagnostics'),api('/api/overview')]);if(summary)summary.textContent=(d.summary||'بررسی انجام شد.')+' · اتصال واقعی تونل از این صفحه تست نمی‌شود.';if(issues)issues.innerHTML=(d.issues||[]).map(x=>'<div class="report-issue '+(String(x).includes('خطا')||String(x).includes('متوقف')||String(x).includes('بسته')?'bad':'')+'">'+esc(x)+'</div>').join('')||'<div class="report-issue good">موردی برای گزارش وجود ندارد.</div>';if(profiles)profiles.innerHTML=(d.profiles||[]).map(p=>'<article class="report-state"><div class="state-title"><span>'+esc(p.label)+'</span><span class="state-chip '+(p.enabled&&p.listener_ok&&p.route_ok?'good':p.enabled?'bad':'neutral')+'">'+(p.enabled?(p.listener_ok&&p.route_ok?'مسیر پاسخ‌گو':'بررسی لازم'):'خاموش')+'</span></div><strong>'+esc(p.status_text||p.status||'—')+'</strong><div class="small">Listener: '+(p.listener_ok?'فعال':'غیرفعال')+' · HTTP '+esc(p.http_status??'—')+' · '+esc(p.latency_ms??'—')+' ms</div><div class="small" style="margin-top:6px">'+esc(p.hint||'')+'</div></article>').join('')||'<div class="small">پروفایلی ثبت نشده است.</div>';if(events){const rows=(o.events||[]).slice(0,12);events.innerHTML=rows.length?'<div class="report-event-table-wrap"><table class="report-event-table"><thead><tr><th scope="col">شرح رویداد</th><th scope="col">سطح</th><th scope="col">زمان</th></tr></thead><tbody>'+rows.map(e=>'<tr><td class="event-message">'+esc(e.message)+'</td><td><span class="event-level">'+esc(e.level)+'</span></td><td class="event-meta">'+esc(e.at)+'</td></tr>').join('')+'</tbody></table></div>':'<div class="small">رویدادی ثبت نشده است.</div>'}}catch(e){if(summary)summary.textContent='گزارش‌گیری ناموفق بود: '+e.message;if(issues)issues.innerHTML='<div class="report-issue bad">'+esc(e.message)+'</div>'}}

function renderClientProfileChoices(profiles){const el=document.getElementById('clientProfileChoices');if(!el)return;el.innerHTML=(profiles||[]).map(p=>'<label class="profile-setting" title="'+esc(p.label)+'"><input type="checkbox" name="clientProfile" value="'+esc(p.key)+'" '+(p.enabled?'checked':'')+(p.enabled?'':' disabled')+'><span>'+esc(p.label)+(p.enabled?'':' · غیرفعال')+'</span><span class="help-dot" title="این گزینه فقط همین پروفایل را برای این سرویس فعال می‌کند؛ پروفایل‌های خاموش سراسری قابل انتخاب نیستند.">؟</span></label>').join('')}

async function setProfile(key,enabled){try{const d=await api('/api/settings/profiles',{method:'PATCH',body:JSON.stringify({profiles:{[key]:enabled}})});renderSettings(d.profiles);renderProtocolCatalog(d.profiles);renderClientProfileChoices(d.profiles);await load()}catch(e){alert(e.message);await load()}}
let editingProfileClientId='';
async function editClientProfiles(id){const c=allClients.find(x=>x.id===id);if(!c)return;editingProfileClientId=id;document.getElementById('profilesClientName').textContent=c.name;try{const d=await api('/api/settings');let selected=null;try{selected=c.profile_keys?JSON.parse(c.profile_keys):null}catch(e){}document.getElementById('editClientProfileChoices').innerHTML=(d.profiles||[]).map(p=>'<label class="profile-setting"><input type="checkbox" name="editClientProfile" value="'+esc(p.key)+'" '+((selected===null?p.enabled:selected.includes(p.key))&&p.enabled?'checked':'')+(p.enabled?'':' disabled')+'><span>'+esc(p.label)+(p.enabled?'':' · غیرفعال')+'</span><span class="help-dot" title="این پروفایل برای همین سرویس فعال یا غیرفعال می‌شود.">؟</span></label>').join('');document.getElementById('profilesDialog').showModal()}catch(e){alert('دریافت پروفایل‌ها ناموفق بود: '+e.message)}}
async function saveClientProfiles(){const profiles=[...document.querySelectorAll('input[name="editClientProfile"]:checked')].map(x=>x.value);if(!profiles.length){alert('حداقل یک پروفایل فعال را انتخاب کن.');return}try{await api('/api/clients/'+editingProfileClientId,{method:'PATCH',body:JSON.stringify({profiles})});document.getElementById('profilesDialog').close();await load()}catch(e){alert('ذخیرهٔ پروفایل‌ها ناموفق بود: '+e.message)}}
function improveFieldLabels(){document.querySelectorAll('.workspace .fields > input[placeholder],.workspace .fields > select').forEach(el=>{if(el.closest('.field'))return;const title=el.getAttribute('placeholder')||el.getAttribute('aria-label')||el.options?.[el.selectedIndex]?.text||'تنظیم';const wrap=document.createElement('label');wrap.className='field';const caption=document.createElement('span');caption.textContent=title;if(el.dataset.i18nPlaceholder)caption.dataset.i18n=el.dataset.i18nPlaceholder;el.parentNode.insertBefore(wrap,el);wrap.append(caption,el);el.removeAttribute('placeholder')})}
async function load(){try{improveFieldLabels();applyLanguage();let d=await api('/api/overview');latestOverview=d;csrf=d.csrf;window.abyssRole=d.role;void checkTelegramSupportPrompt();allClients=d.clients||[];const accountName=document.getElementById('accountUsername');if(accountName)accountName.textContent=d.user?.username||'مدیر پنل';const accountRole=document.getElementById('accountRole');if(accountRole)accountRole.textContent=d.user?.role==='owner'?'مدیر کل':d.user?.role==='reseller'?'نماینده':'مدیر';const backupCard=document.getElementById('backupCard'),settingsCard=document.getElementById('settingsCard');if(backupCard)backupCard.classList.toggle('hidden',d.role!=='root');if(settingsCard)settingsCard.classList.toggle('hidden',d.role!=='root');rootOnly(d.role==='root');const allocation=document.getElementById('allocationStatus');if(allocation)allocation.textContent=d.role==='root'?'مدیریت سهمیه و حساب‌های نمایندگی':('حجم باقی‌مانده برای تخصیص: '+(Number(d.remaining_bytes||0)/1073741824).toFixed(2)+' GB');renderResellers(d.resellers||[]);const total=document.getElementById('total'),active=document.getElementById('active'),xray=document.getElementById('xray'),events=document.getElementById('events');const sideUser=document.getElementById('sidebarAccountUsername'),sideRole=document.getElementById('sidebarAccountRole');if(sideUser)sideUser.textContent=d.user?.username||'admin';if(sideRole)sideRole.textContent=d.role==='root'?'مدیر کل':d.role==='reseller'?'نماینده':'مدیر';if(total)total.textContent=d.total;if(active)active.textContent=d.active;if(xray)xray.textContent=d.xray.running?tr('online'):d.xray.installed?tr('starting'):tr('notInstalled');const eventText=message=>{const value=String(message||''),plain=value.endsWith('.')?value.slice(0,-1):value;if(plain.startsWith('Administrator signed in as ')){if(plain.endsWith('(owner)'))return 'ورود مدیر کل انجام شد';if(plain.endsWith('(viewer)'))return 'ورود ناظر انجام شد';return 'ورود مدیر انجام شد'}if(plain.startsWith('Reseller ')&&plain.endsWith(' signed in'))return 'ورود نماینده انجام شد';if(plain==='Rejected administrator sign-in attempt')return 'تلاش ناموفق برای ورود مدیر ثبت شد';if(plain.startsWith('Visual preview: service created for '))return 'سرویس آزمایشی برای '+plain.slice('Visual preview: service created for '.length)+' ساخته شد';if(plain.startsWith('Created client ')||plain.startsWith('Bot API created client '))return 'سرویس جدید ساخته شد';if(plain.startsWith('Updated client ')||plain.startsWith('Bot API updated client '))return 'تنظیمات سرویس به‌روزرسانی شد';if(plain.startsWith('Reset usage for client ')||plain.startsWith('Bot API reset usage for client '))return 'مصرف ثبت‌شده سرویس صفر شد';if(plain.startsWith('Revoked client ')||plain.startsWith('Bot API revoked client '))return 'سرویس لغو شد';if(plain.startsWith('Client ')&&plain.includes(' automatically disabled: '))return 'سرویس به‌دلیل پایان اعتبار یا سهمیه غیرفعال شد';if(plain==='Updated enabled connection profiles')return 'پروفایل‌های اتصال فعال به‌روزرسانی شدند';if(plain==='Restarting stopped Xray process')return 'پردازش Xray متوقف شده بود و دوباره راه‌اندازی شد';if(plain.startsWith('Xray recovery failed:')||plain.startsWith('Automatic Xray repair failed:'))return 'بازیابی خودکار Xray ناموفق بود';if(plain.startsWith('Profile update rolled back'))return 'تغییر پروفایل‌ها به‌دلیل خطای Xray بازگردانده شد';if(plain.startsWith('Client creation rolled back'))return 'ساخت سرویس به‌دلیل خطای Xray لغو شد';if(plain.startsWith('Client update rolled back'))return 'تغییرات سرویس به‌دلیل خطای Xray بازگردانده شد';if(plain.startsWith('Client revocation rolled back'))return 'لغو سرویس به‌دلیل خطای Xray بازگردانده شد';if(plain==='Administrator created a database backup'||plain==='Administrator downloaded a database backup')return 'نسخه پشتیبان پایگاه داده آماده شد';if(plain==='Database restore completed; a pre-restore database copy was retained'||plain==='Administrator restored a panel database backup')return 'بازیابی پایگاه داده انجام شد و نسخه قبلی نگه‌داری شد';if(plain.startsWith('Created reseller '))return 'حساب نمایندگی با سهمیه ساخته شد';if(plain.startsWith('Created panel account '))return 'حساب مدیریتی جدید ساخته شد';if(plain.startsWith('Updated panel account '))return 'حساب مدیریتی به‌روزرسانی شد';if(plain.startsWith('Owner reset password for panel account '))return 'رمز عبور حساب مدیریتی بازنشانی شد';if(plain.startsWith('Created bot API key '))return 'کلید جدید ربات API ساخته شد';if(plain.startsWith('Revoked bot API key '))return 'کلید ربات API لغو شد';if(plain.startsWith('Safe Xray repair completed:'))return 'تعمیر ایمن Xray انجام شد';if(plain==='Account password changed')return 'رمز عبور حساب تغییر کرد';return value};const eventLevel=level=>({INFO:'اطلاعات',WARNING:'هشدار',WARN:'هشدار',ERROR:'خطا',DEBUG:'اشکال‌زدایی'}[String(level||'').toUpperCase()]||String(level||'—'));if(events)events.innerHTML=(d.events||[]).map(e=>'<div class="small">'+esc(e.at)+' · '+esc(eventLevel(e.level))+' · '+esc(eventText(e.message))+'</div>').join('')||'—';const recent=document.getElementById('recentActivityList');if(recent)recent.innerHTML=(d.events||[]).slice(0,4).map(e=>'<article class="report-event"><span class="event-message"><b>'+esc(eventText(e.message))+'</b></span><span class="event-meta">'+esc(String(e.at||'').replace('T',' ').slice(0,16))+' · '+esc(eventLevel(e.level))+'</span></article>').join('')||'<div class="small">هنوز رویدادی ثبت نشده است.</div>';const dashboardActivity=document.getElementById('dashboardActivityList');if(dashboardActivity){const activityRows=(d.events||[]).slice(0,4);dashboardActivity.innerHTML=activityRows.length?activityRows.map(e=>{const level=String(e.level||'INFO').toUpperCase(),kind=level==='ERROR'?'bad':level==='WARNING'||level==='WARN'?'warning':'info';return '<article class="dashboard-activity-item '+kind+'" role="listitem"><div class="dashboard-activity-item-meta"><span class="dashboard-activity-level">'+esc(eventLevel(e.level))+'</span><time>'+esc(String(e.at||'').replace('T',' ').slice(0,16))+'</time></div><strong>'+esc(eventText(e.message))+'</strong></article>'}).join(''):'<div class="dashboard-activity-empty">هنوز رویدادی ثبت نشده است.</div>'}const quickRows=document.querySelectorAll('#dashboardStatusAccessible .quick-detail-row strong');if(quickRows[0])quickRows[0].textContent=d.xray?.running?'متصل':d.xray?.installed?'متوقف':'نصب نشده';if(quickRows[1])quickRows[1].textContent=String(d.active??0)+' / '+String(d.total??0);renderDashboardQuickDetails(d);renderClients();const settings=await api('/api/settings');renderSettings(settings.profiles);renderProtocolCatalog(settings.profiles);renderClientProfileChoices(settings.profiles);const status=document.getElementById('status');if(status)status.textContent=tr('connected');if(d.role==='root'){await Promise.all([loadAdminUsers(),loadApiKeys()])}await loadMetrics();loadDashboardHealth()}catch(e){const status=document.getElementById('status');if(status)status.textContent=tr('apiError')+e.message;else console.error('Abyss dashboard load failed:',e)}}
async function checkTelegramSupportPrompt(){
 const dialog=document.getElementById('telegramSupportDialog');
 if(!window.abyssRole||!dialog||dialog.open||typeof dialog.showModal!=='function')return;
 try{const state=await api('/api/telegram-support-prompt');if(state.show&&!dialog.open)dialog.showModal()}catch(e){console.warn('Telegram support prompt could not be checked:',e)}
}
function reopenTelegramSupport(){
 const dialog=document.getElementById('telegramSupportDialog');
 if(dialog&&typeof dialog.showModal==='function'&&!dialog.open){
  const status=document.getElementById('telegramSupportStatus');
  if(status)status.textContent='';
  dialog.showModal();
 }
}
async function dismissTelegramSupport(decision){
 if(!['joined','skipped'].includes(decision))return;
 const dialog=document.getElementById('telegramSupportDialog'),status=document.getElementById('telegramSupportStatus');
 const controls=dialog?dialog.querySelectorAll('button,a'):[];
 controls.forEach(control=>{control.setAttribute('aria-disabled','true');if('disabled'in control)control.disabled=true});
 try{await api('/api/telegram-support-prompt',{method:'POST',body:JSON.stringify({decision})});if(dialog?.open)dialog.close()}
 catch(e){controls.forEach(control=>{control.removeAttribute('aria-disabled');if('disabled'in control)control.disabled=false});if(status)status.textContent='ثبت انتخاب انجام نشد؛ دوباره تلاش کن.';console.warn('Telegram support prompt decision could not be saved:',e)}
}
function switchCreationTab(tab){const allowed=['general','profiles'];if(!allowed.includes(tab))return;document.querySelectorAll('[data-creation-panel]').forEach(p=>{const active=p.dataset.creationPanel===tab;p.hidden=!active;p.classList.toggle('is-active',active)});document.querySelectorAll('.creation-tab[role="tab"]').forEach(b=>{const active=b.id===({general:'creationTabGeneral',profiles:'creationTabProfiles'}[tab]);b.classList.toggle('is-active',active);b.setAttribute('aria-selected',String(active))})}
async function add(){const input=document.getElementById('name'),days=document.getElementById('days'),quota=document.getElementById('quota'),note=document.getElementById('note'),hint=document.getElementById('creationFormHint'),submit=document.querySelector('.creation-submit-row button');if(!input||!days||!quota||!note){if(hint)hint.textContent='فرم ساخت کامل بارگذاری نشده است؛ صفحه را تازه‌سازی کن.';return}if(!input.value.trim()){switchCreationTab('general');input.focus();if(hint)hint.textContent='نام سرویس را وارد کن.';return}const profiles=[...document.querySelectorAll('input[name="clientProfile"]:checked')].map(x=>x.value);if(!profiles.length){switchCreationTab('profiles');if(hint)hint.textContent='حداقل یک پروفایل فعال را انتخاب کن.';return}const originalText=submit?.textContent||'ساخت سرویس';if(submit){submit.disabled=true;submit.textContent='در حال ساخت…'}try{const created=await api('/api/clients',{method:'POST',body:JSON.stringify({name:input.value.trim(),duration_days:days.value?Number(days.value):null,quota_gb:quota.value?Number(quota.value):null,note:note.value,profiles})});input.value='';days.value='';quota.value='';note.value='';await load();const search=document.getElementById('search');if(search)search.value='';window.clientSearchTerm='';window.clientPage=1;window.selectedClientId=String(created.id);renderClients();showSection('clients');if(hint)hint.textContent='سرویس ساخته شد؛ جزئیات همان کاربر نمایش داده شد.'}catch(e){if(hint)hint.textContent='ساخت سرویس ناموفق بود: '+e.message;else alert(tr('createError')+e.message)}finally{if(submit){submit.disabled=false;submit.textContent=originalText}}}
async function toggle(id,enabled){try{await api('/api/clients/'+id,{method:'PATCH',body:JSON.stringify({enabled})});await load()}catch(e){alert(e.message)}}
async function revoke(id){if(!confirm(tr('confirmRevoke')))return;try{await api('/api/clients/'+id,{method:'DELETE'});await load()}catch(e){alert(e.message)}}
async function sub(id){try{const d=await api('/api/clients/'+id+'/subscription');const c=allClients.find(x=>x.id===id);const url=d.subscription_url||d.url||d.page_url;document.getElementById('subClientName').textContent=c?c.name:id;document.getElementById('pageUrl').value=url;document.getElementById('openPage').href=url;document.getElementById('subQr').src=d.qr_url||'';document.getElementById('subDialog').showModal()}catch(e){alert(tr('subscriptionError')+e.message)}}
function closeSub(){document.getElementById('subDialog').close()}
async function copyField(id,button){const el=document.getElementById(id);try{await navigator.clipboard.writeText(el.value);if(button){const before=button.innerHTML;button.classList.add('copied');button.innerHTML='✓';button.setAttribute('aria-label','کپی شد');setTimeout(()=>{button.innerHTML=before;button.classList.remove('copied')},1100)}else{const note=document.getElementById('copyStatus');if(note)note.textContent=tr('copied')}}catch(e){el.focus();el.select();const note=document.getElementById('copyStatus');if(note)note.textContent=tr('copyFail')}}
async function editClient(id){const c=allClients.find(x=>x.id===id);if(!c)return;const name=prompt(tr('editName'),c.name);if(name===null)return;const note=prompt(tr('editNote'),c.note||'');if(note===null)return;const daysNow=c.expires_at?Math.max(1,Math.ceil((Date.parse(c.expires_at)-Date.now())/86400000)):'';const days=prompt(tr('editDays'),String(daysNow));if(days===null)return;const quotaNow=c.quota_bytes===null?'':String((c.quota_bytes/1073741824).toFixed(2));const quota=prompt(tr('editQuota'),quotaNow);if(quota===null)return;const changes={};if(name!==c.name)changes.name=name;if(note!==(c.note||''))changes.note=note;if(days.trim()!==String(daysNow))changes.duration_days=days.trim()?Number(days):null;if(quota.trim()!==quotaNow)changes.quota_gb=quota.trim()?Number(quota):null;if(!Object.keys(changes).length)return;try{await api('/api/clients/'+id,{method:'PATCH',body:JSON.stringify(changes)});await load();alert(tr('editSuccess'))}catch(e){alert(tr('changeError')+e.message)}}
async function resetUsage(id){if(!confirm(tr('resetConfirm')))return;try{await api('/api/clients/'+id+'/reset-usage',{method:'POST'});await load();alert(tr('resetSuccess'))}catch(e){alert(e.message)}}
async function changePassword(){let current=prompt(tr('currentPassword'));if(current===null)return;let next=prompt(tr('newPassword'));if(next===null)return;if(next.length<14||!/[A-Za-z]/.test(next)||!/[0-9]/.test(next)){alert(tr('passwordRule'));return}try{await api('/api/password',{method:'POST',body:JSON.stringify({current_password:current,new_password:next})});alert(tr('passwordChanged'))}catch(e){alert(tr('changeError')+e.message)}}
function renderResellers(rows){const el=document.getElementById('resellerList');if(!rows.length){el.innerHTML='<div class="small">نماینده‌ای ساخته نشده است.</div>';return}el.innerHTML=rows.map(x=>'<div class="client"><div class="client-info"><b>'+esc(x.username)+'</b><div class="small">'+(x.enabled?'فعال':'متوقف')+' · تخصیص '+(Number(x.quota_bytes)/1073741824).toFixed(2)+' GB · مصرف تخصیص‌یافته '+(Number(x.allocated_bytes||0)/1073741824).toFixed(2)+' GB · باقی‌مانده '+(Number(x.remaining_bytes||0)/1073741824).toFixed(2)+' GB</div></div><div class="actions"><button onclick="editReseller(\''+x.id+'\',\''+esc(x.username)+'\','+(Number(x.quota_bytes)/1073741824).toFixed(2)+')">ویرایش</button><button onclick="toggleReseller(\''+x.id+'\','+(!x.enabled)+')">'+(x.enabled?'توقف':'فعال‌سازی')+'</button><button class="danger" onclick="removeReseller(\''+x.id+'\')">حذف نماینده</button></div></div>').join('')}
async function addReseller(){const username=document.getElementById('resellerUsername').value.trim(),password=document.getElementById('resellerPassword').value,quota=Number(document.getElementById('resellerQuota').value);try{await api('/api/resellers',{method:'POST',body:JSON.stringify({username,password,quota_gb:quota})});document.getElementById('resellerUsername').value='';document.getElementById('resellerPassword').value='';document.getElementById('resellerQuota').value='';await load();alert('نماینده ساخته شد. نام کاربری و رمز را امن به صاحب آن بده.')}catch(e){alert('ساخت نماینده ناموفق بود: '+e.message)}}
async function editReseller(id,currentUsername,currentQuota){const username=prompt('نام کاربری جدید:',currentUsername);if(username===null)return;const quotaText=prompt('سهمیه کل نماینده (GB):',String(currentQuota));if(quotaText===null)return;const quota=Number(quotaText);if(!Number.isFinite(quota)||quota<0.1){alert('سهمیه نامعتبر است.');return}const password=prompt('رمز جدید (حداقل ۱۴ نویسه، خالی برای حفظ رمز):','');if(password===null)return;const body={username:username.trim(),quota_gb:quota};if(password)body.password=password;try{await api('/api/resellers/'+id,{method:'PATCH',body:JSON.stringify(body)});await load();alert('اطلاعات نماینده به‌روزرسانی شد.')}catch(e){alert('ویرایش ناموفق بود: '+e.message)}}
async function toggleReseller(id,enabled){try{await api('/api/resellers/'+id,{method:'PATCH',body:JSON.stringify({enabled})});await load()}catch(e){alert(e.message)}}
async function removeReseller(id){if(!confirm('نماینده حذف شود؟ ابتدا باید سهمیه‌های تخصیص‌یافته‌اش صفر باشد.'))return;try{await api('/api/resellers/'+id,{method:'DELETE'});await load()}catch(e){alert(e.message)}}
async function restoreBackup(){const f=document.getElementById('restoreFile').files[0];if(!f){alert('ابتدا فایل پشتیبان را انتخاب کن.');return}if(!confirm('بازیابی، پایگاه داده فعلی را جایگزین می‌کند. قبل از ادامه مطمئن شو فایل درست است.'))return;try{const fd=new FormData();fd.append('backup',f);const r=await fetch('/api/backup/restore',{method:'POST',headers:{'X-CSRF-Token':csrf},body:fd});const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.detail||'Restore failed');alert(d.message||'بازیابی انجام شد.');await load()}catch(e){alert('بازیابی ناموفق بود: '+e.message)}}
let __voidGlobalSearchMatches=[];
function hideGlobalSearchResults(){const list=document.getElementById('globalSearchResults');if(list){list.hidden=true;list.replaceChildren()}__voidGlobalSearchMatches=[]}
function renderGlobalSearchResults(){
 const box=document.getElementById('globalSearch'),list=document.getElementById('globalSearchResults');if(!box||!list)return;
 const q=box.value.trim().toLocaleLowerCase('fa');if(!q){hideGlobalSearchResults();return}
 const candidates=[...document.querySelectorAll('.side-nav .nav-item,.abyss-utility-links a,.sidebar-quick-actions button,.workspace button,.workspace a.button-link,.tools button')];
 const seen=new Set();__voidGlobalSearchMatches=[];
 for(const el of candidates){
  if(el.id==='menuToggle'||el.id==='globalSearch'||el.closest('#globalSearchResults')||el.disabled)continue;
  const label=(el.innerText||el.textContent||'').replace(/\s+/g,' ').trim();if(label.length<2||!label.toLocaleLowerCase('fa').includes(q))continue;
  const section=el.closest('[data-section-page]')?.dataset.sectionPage||el.dataset.nav||'';
  const key=label+'|'+section;if(seen.has(key))continue;seen.add(key);
  __voidGlobalSearchMatches.push({el,label,section});
  if(__voidGlobalSearchMatches.length>=8)break;
 }
 list.replaceChildren();
 if(!__voidGlobalSearchMatches.length){const empty=document.createElement('div');empty.className='global-search-empty';empty.textContent='موردی پیدا نشد';list.append(empty);list.hidden=false;return}
 __voidGlobalSearchMatches.forEach((item,index)=>{const b=document.createElement('button');b.type='button';b.className='global-search-result';b.setAttribute('role','option');b.textContent=item.label;b.onclick=()=>chooseGlobalSearchResult(index);list.append(b)});
 list.hidden=false;
}
function chooseGlobalSearchResult(index){
 const item=__voidGlobalSearchMatches[index];if(!item)return;
 const list=document.getElementById('globalSearchResults');if(list)list.hidden=true;
 if(item.el.matches('.nav-item')){item.el.click();return}
 if(item.section)showSection(item.section);
 if(item.el.isConnected){item.el.scrollIntoView({block:'nearest',behavior:'smooth'});item.el.click()}
}
function runGlobalSearch(){
 const box=document.getElementById('globalSearch');if(!box)return;
 renderGlobalSearchResults();
 if(__voidGlobalSearchMatches.length)chooseGlobalSearchResult(0);
 else if(box.value.trim()) {const list=document.getElementById('globalSearchResults');if(list)list.hidden=false}
}
function showPanelHelp(){const dialog=document.getElementById('panelHelpDialog');if(dialog&&!dialog.open)dialog.showModal()}
function showSection(name){const previous=document.querySelector('[data-section-page]:not(.nav-hidden)')?.dataset.sectionPage;document.querySelectorAll('[data-section-page]').forEach(el=>{const inactive=el.dataset.sectionPage!==name;el.classList.toggle('nav-hidden',inactive);if(inactive)el.style.setProperty('display','none','important');else el.style.removeProperty('display')});document.querySelectorAll('[data-nav]').forEach(el=>el.classList.toggle('active',el.dataset.nav===name));document.querySelectorAll('[data-settings-tab]').forEach(el=>el.classList.toggle('active',el.dataset.settingsTab===name));const titles={dashboard:'داشبورد',clients:'مدیریت کاربران',create:'ساخت سرویس',servers:'مدیریت سرورها',protocols:'پروتکل‌ها',reports:'گزارش‌ها',reseller:'حساب‌های نمایندگی و سهمیه',settings:'تنظیمات اتصال',diagnostics:'عیب‌یابی هوشمند',backup:'پشتیبان‌گیری و بازیابی',admins:'مدیریت مدیران داشبورد',apikeys:'کلیدهای API پنل',salesbot:'بات فروش تلگرام',events:'رویدادهای اخیر'};const title=document.getElementById('sectionTitle');if(title)title.textContent=titles[name]||'Abyss Tunnel';const side=document.getElementById('sidebar');if(side&&innerWidth<=850)side.classList.remove('open');if(name==='servers')loadServerStatus();if(name==='apikeys')loadApiKeys();if(name==='salesbot')loadSalesBotSettings();if(name==='reports')loadReports();if(name==='protocols')loadProtocolCatalog();if(name==='dashboard'&&previous!=='dashboard'&&latestOverview)loadMetrics();else if(previous==='dashboard'&&name!=='dashboard')trafficMetricsRequestId++}
function toggleSidebar(){const side=document.getElementById('sidebar');if(side)side.classList.toggle('open')}
function rootOnly(show){document.querySelectorAll('[data-owner-only]').forEach(el=>el.classList.toggle('hidden',!show))}
let trafficChartPeriod='24h';
let trafficMetricsRequestId=0;
async function loadMetrics(period=trafficChartPeriod){
 if(!['24h','7d','30d'].includes(period))period='24h';
 const requestId=++trafficMetricsRequestId;
 trafficChartPeriod=period;
 try{
  const d=await api('/api/system/metrics?period='+encodeURIComponent(period));
  // A slower response for an older period must never overwrite the current chart.
  if(requestId!==trafficMetricsRequestId||period!==trafficChartPeriod)return;
  const m=d.current||{};
  const set=(id,value)=>{const el=document.getElementById(id);if(el)el.textContent=value};
  const speed=((Number(m.traffic_bytes_per_second)||0)/1048576).toFixed(3)+' MB/s';
  const traffic=((Number(m.recorded_traffic_bytes)||0)/1073741824).toFixed(3)+' GB';
  const cpu=Number(m.cpu_percent),ram=Number(m.memory_used_percent),disk=Number(m.disk_used_percent);
  const setGauge=(id,value)=>{const el=document.getElementById(id);if(el)el.style.setProperty('--value',Number.isFinite(value)?Math.max(0,Math.min(100,value)):0)};
  setGauge('dashCpuGauge',cpu);setGauge('dashRamGauge',ram);setGauge('dashDiskGauge',disk);
  setGauge('dashSpeedGauge',(Number(m.traffic_bytes_per_second)||0)/(10*1024*1024)*100);
  set('dashCpu',m.cpu_percent==null?'—':m.cpu_percent+'%');
  set('dashRam',m.memory_used_percent==null?'—':m.memory_used_percent+'%');
  set('dashDisk',m.disk_used_percent==null?'—':m.disk_used_percent+'%');
  set('dashSpeed',speed);
  set('dashLoad',Array.isArray(m.load_average)&&m.load_average.length?m.load_average.join(' / '):'—');
  set('dashTraffic',traffic);
  set('dashboardTraffic',traffic);
  set('dashboardMetricNote','آخرین به‌روزرسانی منابع: '+(m.at||'—'));
  set('dashLocation',(m.server_location_flag||'🌐')+' '+(m.server_location?.country||'نامشخص'));
  document.querySelectorAll('[data-traffic-period]').forEach(button=>{
   const active=button.dataset.trafficPeriod===period;
   button.classList.toggle('is-active',active);button.setAttribute('aria-pressed',String(active));
  });
  drawUsageSparkline(d.traffic_history||[],period,Number(d.traffic_history_count)||0);
 }catch(e){
  if(requestId!==trafficMetricsRequestId)return;
  const el=document.getElementById('dashboardMetricNote');
  if(el)el.textContent='خطا در دریافت وضعیت منابع: '+e.message;
 }
}
function setTrafficChartPeriod(period){
 if(!['24h','7d','30d'].includes(period))return;
 trafficChartPeriod=period;
 document.querySelectorAll('[data-traffic-period]').forEach(button=>{
  const active=button.dataset.trafficPeriod===period;
  button.classList.toggle('is-active',active);button.setAttribute('aria-pressed',String(active));
 });
 loadMetrics(period);
}
function drawUsageSparkline(history,period,totalSamples){
 const c=document.getElementById('usageSparkline');if(!c)return;
 const points=Array.isArray(history)?history:[];
 const w=Math.max(260,Math.floor(c.clientWidth||600)),h=Math.max(108,Math.floor(c.clientHeight||144)),dpr=Math.min(devicePixelRatio||1,1.25);
 const pixelWidth=Math.round(w*dpr),pixelHeight=Math.round(h*dpr);
 if(c.width!==pixelWidth)c.width=pixelWidth;
 if(c.height!==pixelHeight)c.height=pixelHeight;
 const ctx=c.getContext('2d');if(!ctx)return;
 ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,w,h);
 const root=getComputedStyle(document.documentElement);
 const grid=root.getPropertyValue('--ab-line').trim()||'rgba(170,174,182,.18)';
 const line=root.getPropertyValue('--chart-cpu').trim()||'#c8cad0';
 const muted=root.getPropertyValue('--ab-muted').trim()||'rgba(200,202,208,.7)';
 const left=43,right=w-8,top=12,bottom=h-22,plotH=bottom-top;
 const values=points.map(v=>Math.max(0,Number(v.recorded_traffic_bytes)||0)/1073741824);
 const rawMax=Math.max(0,...values),power=Math.pow(10,Math.floor(Math.log10(rawMax||1))),ratio=rawMax/power;
 const axisMax=(ratio<=1?1:ratio<=2?2:ratio<=5?5:10)*power;
 ctx.font='10px Vazirmatn,Tahoma,sans-serif';ctx.textAlign='right';ctx.textBaseline='middle';
 ctx.strokeStyle=grid;ctx.lineWidth=.65;
 for(let i=0;i<5;i++){
  const y=top+i*plotH/4,v=axisMax*(1-i/4);
  ctx.beginPath();ctx.moveTo(left,y);ctx.lineTo(right,y);ctx.stroke();
  ctx.fillStyle=muted;ctx.fillText(v.toLocaleString('en-US',{maximumFractionDigits:2})+' GB',left-6,y);
 }
 if(points.length){
  const point=(sample,i)=>{
   const value=Math.max(0,Number(sample.recorded_traffic_bytes)||0)/1073741824;
   return {x:points.length===1?right:left+i*(right-left)/(points.length-1),y:bottom-Math.min(1,value/axisMax)*plotH};
  };
  if(points.length>1){
   ctx.beginPath();points.forEach((sample,i)=>{const p=point(sample,i);if(i===0)ctx.moveTo(p.x,p.y);else ctx.lineTo(p.x,p.y)});
   ctx.lineTo(right,bottom);ctx.lineTo(left,bottom);ctx.closePath();ctx.globalAlpha=.17;ctx.fillStyle=line;ctx.fill();ctx.globalAlpha=1;
  }
  ctx.beginPath();points.forEach((sample,i)=>{const p=point(sample,i);if(i===0)ctx.moveTo(p.x,p.y);else ctx.lineTo(p.x,p.y)});
  ctx.strokeStyle=line;ctx.lineWidth=1.8;ctx.lineJoin='round';ctx.lineCap='round';ctx.stroke();
  const newest=point(points[points.length-1],points.length-1);
  ctx.beginPath();ctx.arc(newest.x,newest.y,2.5,0,Math.PI*2);ctx.fillStyle=line;ctx.fill();
  if(points.length>1){
   const stamp=sample=>{
    const d=new Date(Number(sample.at)*1000);
    return period==='24h'?d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',hourCycle:'h23'}):d.toLocaleDateString([],{month:'2-digit',day:'2-digit'});
   };
   const labels=[{i:0,x:left,align:'left'},{i:Math.floor((points.length-1)/2),x:(left+right)/2,align:'center'},{i:points.length-1,x:right,align:'right'}];
   ctx.fillStyle=muted;ctx.font='10px Vazirmatn,Tahoma,sans-serif';ctx.textBaseline='alphabetic';
   labels.forEach(item=>{ctx.textAlign=item.align;ctx.fillText(stamp(points[item.i]),item.x,h-4)});
  }
 }
 const note=document.getElementById('chartNote');
 const periodLabel={'24h':'۲۴ ساعت اخیر','7d':'۷ روز اخیر','30d':'۳۰ روز اخیر'}[period]||'بازهٔ انتخاب‌شده';
 if(note)note.textContent=totalSamples<2?'تاریخچهٔ مصرف واقعی در حال جمع‌آوری است؛ نمونه‌ها هر دقیقه ثبت می‌شوند.':periodLabel+' · '+totalSamples.toLocaleString('fa-IR')+' نمونهٔ واقعی';
 c.setAttribute('aria-label','نمودار واقعی مصرف ثبت‌شده بر حسب گیگابایت ('+period+'); '+points.length);
}
async function runDiagnostics(){const summary=document.getElementById('diagnosticSummary'),out=document.getElementById('diagnosticResults');if(summary)summary.textContent='در حال بررسی تنظیمات، Xray، Nginx و همه مسیرها…';if(out)out.innerHTML='';try{const carrier=document.getElementById('diagnosticCarrier')?.value||'mci';const d=await api('/api/system/diagnostics?carrier='+encodeURIComponent(carrier));if(summary)summary.textContent=d.summary+' · اپراتور: '+d.carrier_label+' · مسیر داخلی است، نه پینگ واقعی تونل.';if(out)out.innerHTML=(d.profiles||[]).map(p=>'<div class="diag-item"><b>'+esc(p.label)+'</b><div class="small">حالت: '+esc(p.mode||p.network)+' · HTTP '+esc(p.http_status??'—')+' · '+esc(p.latency_ms??'—')+' ms · پینگ کاربران: '+(p.average_latency_ms==null?'—':esc(p.average_latency_ms)+' ms ('+esc(p.latency_reports??0)+')')+' · گزارش: '+esc(p.feedback_reports??0)+' · موفقیت: '+(p.feedback_success_rate==null?'—':esc(p.feedback_success_rate)+'%')+'</div><div class="'+(p.route_ok?'diag-ok':'diag-bad')+'">'+esc(p.status_text||p.hint||p.status)+'</div><div class="small">پیشنهاد: '+esc(p.recommendation||p.hint||'—')+'</div></div>').join('')}catch(e){if(summary)summary.textContent='خطای عیب‌یابی: '+e.message}}
async function repairDiagnostics(){if(!confirm('اعتبارسنجی تنظیمات و راه‌اندازی مجدد امن انجام شود؟'))return;const summary=document.getElementById('diagnosticSummary');if(summary)summary.textContent='در حال اعتبارسنجی و تعمیر…';try{const d=await api('/api/system/diagnostics/repair',{method:'POST',body:JSON.stringify({})});if(summary)summary.textContent=d.message||'تعمیر انجام شد.';await runDiagnostics();await load()}catch(e){if(summary)summary.textContent='تعمیر ناموفق بود: '+e.message}}
async function checkProfileRoutes(){const el=document.getElementById('profileChecks');if(el)el.textContent='در حال بررسی Xray، پورت‌ها و مسیرهای وب…';try{const d=await api('/api/system/diagnostics');const lines=['Xray: '+(d.xray_running?'در حال اجرا':d.xray_installed?'نصب شده ولی اجرا نیست':'نصب نیست'),'آزمون تنظیمات: '+(d.config_test?.ok?'موفق':d.config_test?.status||'نامشخص'),...(d.issues||[]).map(x=>'⚠ '+x),...(d.profiles||[]).map(x=>x.label+': '+(x.status==='disabled'?'غیرفعال':(x.listener_ok?'پورت باز':'پورت بسته')+' · '+(x.route_ok?'مسیر وب پاسخ داد':'خطای مسیر')+' · تونل واقعی: تست نشده'))];if(el)el.textContent=lines.join('\n')}catch(e){if(el)el.textContent='خطای بررسی هوشمند: '+e.message}} async function repairXray(){if(!confirm('تنظیمات Xray بررسی و سرویس در صورت امکان دوباره راه‌اندازی می‌شود؛ اتصال‌های فعال ممکن است برای چند ثانیه قطع شوند. ادامه؟'))return;const el=document.getElementById('profileChecks');if(el)el.textContent='در حال اعتبارسنجی تنظیمات و تلاش برای راه‌اندازی مجدد Xray…';try{const d=await api('/api/system/diagnostics/repair',{method:'POST',body:JSON.stringify({})});if(el)el.textContent=d.message||'عملیات ترمیم تمام شد.';await checkProfileRoutes()}catch(e){if(el)el.textContent='ترمیم انجام نشد: '+e.message}}
async function loadAdminUsers(){const el=document.getElementById('adminUsersList');if(!el)return;try{const d=await api('/api/admin/users');el.innerHTML=(d.users||[]).map(u=>'<div class="client"><div class="client-info"><b>'+esc(u.username)+'</b><div class="small">'+esc(u.role)+' · '+(u.enabled?'فعال':'غیرفعال')+'</div></div><div class="actions"><button onclick="togglePanelAdmin(\''+u.id+'\','+(!u.enabled)+')">'+(u.enabled?'غیرفعال‌کردن':'فعال‌کردن')+'</button></div></div>').join('')||'<div class="small">حساب دیگری ثبت نشده است.</div>'}catch(e){el.textContent='خطای دریافت مدیران: '+e.message}}
async function createPanelAdmin(){const username=document.getElementById('adminUsername').value.trim(),password=document.getElementById('adminPassword').value,role=document.getElementById('adminRole').value;if(!username||password.length<14||!/[A-Za-z]/.test(password)||!/[0-9]/.test(password)){alert('نام کاربری را وارد کن؛ رمز باید حداقل ۱۴ نویسه و شامل حرف و عدد باشد.');return}try{await api('/api/admin/users',{method:'POST',body:JSON.stringify({username,password,role})});document.getElementById('adminUsername').value='';document.getElementById('adminPassword').value='';await loadAdminUsers();alert('حساب مدیر ساخته شد.')}catch(e){alert('ساخت حساب ناموفق بود: '+e.message)}}
async function togglePanelAdmin(id,enabled){try{await api('/api/admin/users/'+id,{method:'PATCH',body:JSON.stringify({enabled})});await loadAdminUsers()}catch(e){alert(e.message)}}
async function loadApiKeys(){const el=document.getElementById('apiKeysList');if(!el)return;try{const d=await api('/api/admin/api-keys');el.innerHTML=(d.keys||[]).map(k=>'<div class="client"><div class="client-info"><b>'+esc(k.name)+'</b><div class="small">'+esc(k.token_prefix)+' · '+esc((k.scopes||[]).join(', '))+' · '+(k.enabled?'فعال':'لغوشده')+'</div></div>'+(k.enabled?'<button class="danger" onclick="revokeApiKey(\''+k.id+'\')">لغو کلید</button>':'')+'</div>').join('')||'<div class="small">کلیدی ساخته نشده است.</div>'}catch(e){el.textContent='خطای دریافت کلیدها: '+e.message}}
async function createApiKey(){const name=document.getElementById('apiKeyName').value.trim(),expiry=document.getElementById('apiKeyExpiry').value,scopes=[...document.querySelectorAll('.apiScope:checked')].map(x=>x.value);if(!name||!scopes.length){alert('نام کلید و حداقل یک مجوز را انتخاب کن.');return}try{const d=await api('/api/admin/api-keys',{method:'POST',body:JSON.stringify({name,scopes,expires_in_days:expiry?Number(expiry):null})});document.getElementById('apiKeyName').value='';alert('این کلید فقط همین یک بار نمایش داده می‌شود؛ آن را در جای امن ذخیره کن:\n\n'+d.token);await loadApiKeys()}catch(e){alert('ساخت کلید ناموفق بود: '+e.message)}}
async function revokeApiKey(id){if(!confirm('این کلید API لغو شود؟'))return;try{await api('/api/admin/api-keys/'+id,{method:'DELETE'});await loadApiKeys()}catch(e){alert(e.message)}}

function salesBotPlansFromForm(){
 const host=document.getElementById('salesBotPlans');if(!host)return [];
 return [...host.querySelectorAll('.sales-bot-plan')].map(row=>({
  id:row.querySelector('[data-plan-id]')?.value.trim()||'',
  name:row.querySelector('[data-plan-name]')?.value.trim()||'',
  volume_gb:Number(row.querySelector('[data-plan-volume]')?.value),
  duration_days:Number(row.querySelector('[data-plan-days]')?.value),
  price_toman:Number(row.querySelector('[data-plan-price]')?.value),
  description:row.querySelector('[data-plan-description]')?.value.trim()||'',
  profiles:(row.querySelector('[data-plan-profiles]')?.value||'').split(',').map(x=>x.trim()).filter(Boolean)
 }));
}
function renderSalesBotPlans(plans){
 const host=document.getElementById('salesBotPlans');if(!host)return;
 if(!Array.isArray(plans)||!plans.length){host.innerHTML='<div class="small">هنوز طرحی تعریف نشده است؛ برای افزودن طرح از دکمه پایین استفاده کن.</div>';return}
 host.innerHTML=plans.map(plan=>'<article class="sales-bot-plan"><input type="hidden" data-plan-id value="'+esc(String(plan.id||''))+'"><label class="field"><span>نام طرح</span><input data-plan-name maxlength="48" value="'+esc(String(plan.name||''))+'" placeholder="مثلاً 10 گیگ"></label><label class="field"><span>حجم (GB)</span><input data-plan-volume type="number" min="1" max="1000" step="1" inputmode="numeric" value="'+esc(String(plan.volume_gb??10))+'"></label><label class="field"><span>اعتبار (روز)</span><input data-plan-days type="number" min="1" max="3650" step="1" inputmode="numeric" value="'+esc(String(plan.duration_days??30))+'"></label><label class="field"><span>قیمت (تومان)</span><input data-plan-price type="number" min="1" max="100000000" step="1" inputmode="numeric" value="'+esc(String(plan.price_toman??20000))+'"></label><label class="field"><span>توضیح طرح / نوع سرویس</span><input data-plan-description maxlength="300" value="'+esc(String(plan.description||''))+'" placeholder="مثلاً مناسب استفاده روزانه یا گیمینگ"></label><label class="field"><span>پروفایل‌های قابل ارائه (کلیدها با ویرگول)</span><input data-plan-profiles value="'+esc((Array.isArray(plan.profiles)?plan.profiles:[]).join(', '))+'" placeholder="ws, xhttp_auto"><small>کلیدها را از بخش پروتکل‌ها بردار؛ خالی یعنی همه پروفایل‌های فعال پنل.</small></label><button type="button" class="danger sales-plan-delete" onclick="removeSalesBotPlan(this)">حذف</button></article>').join('');
}
function addSalesBotPlan(){
 const plans=salesBotPlansFromForm();plans.push({id:'plan'+Math.random().toString(36).slice(2,9),name:'',volume_gb:10,duration_days:30,price_toman:20000});
 renderSalesBotPlans(plans);
 const input=document.querySelector('#salesBotPlans .sales-bot-plan:last-child [data-plan-name]');if(input)input.focus();
}
function removeSalesBotPlan(button){
 const row=button?.closest('.sales-bot-plan');if(row)row.remove();
 const host=document.getElementById('salesBotPlans');
 if(host&&!host.querySelector('.sales-bot-plan'))host.innerHTML='<div class="small">همه طرح‌ها حذف شده‌اند؛ برای افزودن طرح جدید دکمه پایین را بزن.</div>';
}
async function loadSalesBotPayments(){
 const host=document.getElementById('salesBotPayments');if(!host)return;
 try{
  const d=await api('/api/sales-bot/payments'),rows=d.payments||[];
  host.innerHTML=rows.length?rows.map(p=>'<article class="sales-bot-payment-row"><div><b>'+esc(String(p.telegram_id||''))+'</b><div class="small">'+esc(String(p.id||'').slice(0,12))+' · '+esc(String(p.created_at||''))+'</div></div><strong>'+Number(p.amount_toman||0).toLocaleString('fa-IR')+' تومان</strong><span class="sales-bot-payment-state">'+(p.status==='awaiting_review'?'در انتظار بررسی مدیر':'در انتظار دریافت رسید')+'</span></article>').join(''):'<div class="small">رسید پرداختی در انتظار بررسی وجود ندارد.</div>';
 }catch(e){host.textContent='دریافت رسیدها ناموفق بود: '+e.message}
}
async function loadSalesBotSettings(){
 const status=document.getElementById('salesBotStatus');if(!status)return;
 status.dataset.loaded='false';status.textContent='در حال دریافت وضعیت…';
 try{
  const d=await api('/api/sales-bot/settings'),set=(id,value)=>{const el=document.getElementById(id);if(el)el.textContent=value};
  set('salesBotUsername',d.bot_username?'@'+d.bot_username:(d.configured?'نام کاربری هنوز از تلگرام دریافت نشده':'تنظیم نشده'));
  set('salesBotUserCount',Number(d.users||0).toLocaleString('fa-IR'));
  set('salesBotPendingCount',Number(d.pending_payments||0).toLocaleString('fa-IR'));
  set('salesBotPendingAmount',Number(d.pending_amount_toman||0).toLocaleString('fa-IR')+' تومان');
  const adminRoles=typeof d.admin_roles==='string'?JSON.parse(d.admin_roles||'{}'):(d.admin_roles||{});
  const adminIds=Array.isArray(d.admin_telegram_ids)?d.admin_telegram_ids:(d.admin_telegram_id||'').split(/[;,\s]+/).filter(Boolean);
  const roleGroups={owner:[],payments:[],support:[],viewer:[]};
  const fallbackAdminRole=adminIds.length===1?'owner':'viewer';
  adminIds.forEach(id=>{const role=adminRoles[id]||fallbackAdminRole;(roleGroups[role]||roleGroups.viewer).push(id)});
  document.getElementById('salesBotOwnerIds').value=roleGroups.owner.join('\n');
  document.getElementById('salesBotPaymentAdminIds').value=roleGroups.payments.join('\n');
  document.getElementById('salesBotSupportAdminIds').value=roleGroups.support.join('\n');
  document.getElementById('salesBotViewerAdminIds').value=roleGroups.viewer.join('\n');
  document.getElementById('salesBotAdminId').value=adminIds.join(',');
  document.getElementById('salesBotAdminRoles').value=adminIds.map(id=>id+'='+(adminRoles[id]||fallbackAdminRole)).join('\n');
  document.getElementById('salesBotDisplayName').value=d.bot_display_name||'Void';
  document.getElementById('salesBotDescription').value=d.bot_description||'';
  document.getElementById('salesBotShortDescription').value=d.bot_short_description||'';
  document.getElementById('salesBotWelcomeMessage').value=d.welcome_message||'';
  const menuLabels=d.menu_labels||{};
  document.getElementById('salesBotMenuBuy').value=menuLabels.buy||'🛒 خرید سرویس';
  document.getElementById('salesBotMenuServices').value=menuLabels.services||'📦 سرویس‌های من';
  document.getElementById('salesBotMenuWallet').value=menuLabels.wallet||'💳 کیف پول';
  document.getElementById('salesBotMenuReferral').value=menuLabels.referral||'👥 دعوت دوستان';
  document.getElementById('salesBotMenuSupport').value=menuLabels.support||'🆘 پشتیبانی';
  document.getElementById('salesBotMenuFaq').value=menuLabels.faq||'❓ راهنما و سوالات متداول';
  document.getElementById('salesBotFaqText').value=d.faq_text||'';
  document.getElementById('salesBotPaymentInfo').value=d.payment_info||'';
  document.getElementById('salesBotCardNumber').value=d.payment_card_number||'';
  document.getElementById('salesBotCardHolder').value=d.payment_card_holder||'';
  const token=document.getElementById('salesBotToken');token.value='';
  token.placeholder=d.configured?'توکن ذخیره شده ('+(d.token_masked||'••••')+')؛ برای تغییر توکن جدید وارد کن':'توکن BotFather را وارد کن';
  const hint=document.getElementById('salesBotTokenHint');
  if(hint)hint.textContent=d.configured?'توکن ذخیره‌شده ('+(d.token_masked||'••••')+') قابل بازیابی نیست؛ برای تغییر، توکن جدید وارد کن و برای نگه‌داشتن توکن فعلی، کادر را خالی بگذار.':'توکن ربات پس از ذخیره هرگز دوباره به مرورگر برگردانده نمی‌شود.';
  renderSalesBotPlans(d.plans||[]);
  status.textContent=d.configured?'ربات پیکربندی شده':'ربات هنوز متصل نشده';
  status.className='state-chip '+(d.configured?'good':'neutral');status.dataset.loaded='true';
  await loadSalesBotPayments();
 }catch(e){status.textContent='خطای دریافت تنظیمات: '+e.message;status.className='state-chip bad';status.dataset.loaded='error'}
}
function salesBotAdminAssignments(){
 const normalize=value=>(value||'').replace(/[۰-۹]/g,d=>String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d))).replace(/[٠-٩]/g,d=>String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)));
 const parse=id=>normalize(document.getElementById(id)?.value||'').replace(/[،؛;]/g,',').split(/[\s,]+/).map(x=>x.trim()).filter(Boolean);
 const groups=[['owner','salesBotOwnerIds'],['payments','salesBotPaymentAdminIds'],['support','salesBotSupportAdminIds'],['viewer','salesBotViewerAdminIds']];
 const all=[],roles=[],seen=new Set();
 for(const [role,id] of groups){for(const value of parse(id)){
  if(!/^\d{5,20}$/.test(value))throw new Error('شناسه مدیر باید فقط شامل ۵ تا ۲۰ رقم باشد.');
  if(seen.has(value))throw new Error('یک شناسه در بیش از یک نقش وارد شده است: '+value);
  seen.add(value);all.push(value);roles.push(value+'='+role);
 }}
 if(all.length>20)throw new Error('حداکثر ۲۰ مدیر می‌توانی ثبت کنی.');
 if(all.length&&!parse('salesBotOwnerIds').length)throw new Error('برای فعال شدن بات، حداقل یک شناسه در بخش Owner ثبت کن.');
 return {admin_telegram_id:all.join(','),admin_roles:roles.join('\n')};
}
async function saveSalesBotSettings(){
 const status=document.getElementById('salesBotActionStatus'),token=document.getElementById('salesBotToken').value.trim();
 let admins;try{admins=salesBotAdminAssignments()}catch(e){if(status)status.textContent=e.message;return}
 const payload={token,...admins,bot_display_name:document.getElementById('salesBotDisplayName').value.trim(),bot_description:document.getElementById('salesBotDescription').value.trim(),bot_short_description:document.getElementById('salesBotShortDescription').value.trim(),welcome_message:document.getElementById('salesBotWelcomeMessage').value.trim(),menu_labels:{buy:document.getElementById('salesBotMenuBuy').value.trim(),services:document.getElementById('salesBotMenuServices').value.trim(),wallet:document.getElementById('salesBotMenuWallet').value.trim(),referral:document.getElementById('salesBotMenuReferral').value.trim(),support:document.getElementById('salesBotMenuSupport').value.trim(),faq:document.getElementById('salesBotMenuFaq').value.trim()},faq_text:document.getElementById('salesBotFaqText').value.trim(),payment_info:document.getElementById('salesBotPaymentInfo').value,payment_card_number:document.getElementById('salesBotCardNumber').value.replace(/[۰-۹]/g,d=>String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d))).replace(/[٠-٩]/g,d=>String('٠١٢٣٤٥٦٧٨٩'.indexOf(d))).replace(/\D/g,''),payment_card_holder:document.getElementById('salesBotCardHolder').value.trim(),plans:salesBotPlansFromForm()};
 if(payload.plans.some(p=>!p.name||!Number.isInteger(p.volume_gb)||!Number.isInteger(p.duration_days)||!Number.isInteger(p.price_toman)||p.volume_gb<1||p.duration_days<1||p.price_toman<1)){if(status)status.textContent='نام، حجم، اعتبار و قیمت صحیح همه طرح‌ها را کامل کن.';return}
 if(status)status.textContent='در حال ذخیره تنظیمات…';
 try{await api('/api/sales-bot/settings',{method:'PUT',body:JSON.stringify(payload)});document.getElementById('salesBotToken').value='';if(status)status.textContent='تنظیمات ذخیره شد. برای تأیید واقعی توکن، «بررسی اتصال تلگرام» را بزن.';await loadSalesBotSettings()}
 catch(e){if(status)status.textContent='ذخیره ناموفق بود: '+e.message}
}
async function testSalesBot(){
 const status=document.getElementById('salesBotActionStatus');if(status)status.textContent='در حال بررسی اتصال به Telegram Bot API…';
 try{const result=await api('/api/sales-bot/test',{method:'POST',body:JSON.stringify({token:document.getElementById('salesBotToken').value.trim()})});if(status)status.textContent='اتصال موفق است: @'+(result.username||'ربات');await loadSalesBotSettings()}
 catch(e){if(status)status.textContent='بررسی اتصال ناموفق بود: '+e.message}
}

applyLanguage();showSection('dashboard');load();loadMetrics();setInterval(()=>{const activeSection=document.querySelector('[data-section-page]:not(.nav-hidden)')?.dataset.sectionPage;if(document.visibilityState==='visible'&&activeSection==='dashboard')loadMetrics()},15000);'''


# Abyss visual themes: royal-black/gold, angelic-white, and restrained color atmospheres.
ABYSS_THEME_CSS = r"""<style id="abyss-theme-system">
:root{--ab-bg:#050505;--ab-panel:rgba(16,16,18,.94);--ab-line:rgba(150,154,162,.20);--ab-accent:#bfc3ca;--ab-accent-hi:#e7e9ed;--ab-text:#f0f1f3;--ab-muted:#9b9ea5;--ab-glass:rgba(255,255,255,.035);--ab-glow:rgba(160,164,172,.055);--ab-input:rgba(7,7,8,.92);color-scheme:dark}
html[data-abyss-theme="abyss"]{--ab-bg:#050505;--ab-panel:rgba(15,15,17,.96);--ab-line:rgba(158,162,170,.20);--ab-accent:#c0c3ca;--ab-accent-hi:#f0f1f4;--ab-text:#f0f1f3;--ab-muted:#a0a2a8;--ab-glass:rgba(255,255,255,.035);--ab-glow:rgba(165,169,177,.055);--ab-input:rgba(7,7,8,.94);color-scheme:dark}
html[data-abyss-theme="angel"]{--ab-bg:#f4f3ef;--ab-panel:rgba(255,255,253,.97);--ab-line:rgba(163,148,119,.24);--ab-accent:#a8956f;--ab-accent-hi:#c5b48f;--ab-text:#292a2d;--ab-muted:#77766f;--ab-glass:rgba(164,149,119,.055);--ab-glow:rgba(188,173,143,.075);--ab-input:rgba(255,255,252,.98);color-scheme:light}
html[data-abyss-theme="graphite"]{--ab-bg:#111214;--ab-panel:rgba(26,27,30,.98);--ab-line:rgba(185,187,192,.17);--ab-accent:#b8bbc2;--ab-accent-hi:#f0f1f3;--ab-text:#eceef1;--ab-muted:#a3a6ad;--ab-glass:rgba(255,255,255,.025);--ab-glow:rgba(255,255,255,.025);--ab-input:rgba(18,19,21,.98);color-scheme:dark}
html[data-abyss-theme="slate"]{--ab-bg:#121314;--ab-panel:rgba(25,26,28,.98);--ab-line:rgba(175,178,184,.17);--ab-accent:#b8bac0;--ab-accent-hi:#eceef1;--ab-text:#edf0f4;--ab-muted:#a5a8af;--ab-glass:rgba(255,255,255,.03);--ab-glow:rgba(175,178,184,.035);--ab-input:rgba(15,16,18,.98);color-scheme:dark}
html[data-abyss-theme="ocean"]{--ab-bg:#0d0e10;--ab-panel:rgba(23,24,27,.98);--ab-line:rgba(160,164,171,.18);--ab-accent:#b7bac1;--ab-accent-hi:#eceef2;--ab-text:#edf0f3;--ab-muted:#a3a6ad;--ab-glass:rgba(255,255,255,.03);--ab-glow:rgba(150,154,162,.035);--ab-input:rgba(8,9,11,.98);color-scheme:dark}
html[data-abyss-theme="emerald"]{--ab-bg:#0d100e;--ab-panel:rgba(23,27,24,.98);--ab-line:rgba(155,168,158,.18);--ab-accent:#b7beb9;--ab-accent-hi:#e9eeea;--ab-text:#edf1ed;--ab-muted:#a5ada7;--ab-glass:rgba(255,255,255,.03);--ab-glow:rgba(140,154,143,.035);--ab-input:rgba(8,11,9,.98);color-scheme:dark}
html[data-abyss-theme="paper"]{--ab-bg:#f3f4f5;--ab-panel:rgba(255,255,255,.98);--ab-line:rgba(65,74,84,.15);--ab-accent:#5e6b79;--ab-accent-hi:#34404b;--ab-text:#252a30;--ab-muted:#6f7881;--ab-glass:rgba(30,40,50,.025);--ab-glow:rgba(90,100,110,.035);--ab-input:rgba(255,255,255,.99);color-scheme:light}
html,body{min-height:100%;background:var(--ab-bg)!important;color:var(--ab-text)!important}
body{position:relative;background-image:radial-gradient(ellipse at 82% 14%,var(--ab-glow),transparent 37%),radial-gradient(ellipse at 14% 78%,var(--ab-glow),transparent 42%)!important;background-size:100% 100%;animation:none!important}
body:before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;opacity:.14;background:radial-gradient(ellipse at 18% 20%,var(--ab-glow),transparent 32%),radial-gradient(ellipse at 82% 80%,var(--ab-glow),transparent 38%);animation:none!important}
body:after{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;opacity:.075;background-image:radial-gradient(1px 1px at 12% 18%,var(--ab-accent-hi) 98%,transparent),radial-gradient(1px 1px at 79% 32%,var(--ab-text) 98%,transparent),radial-gradient(1px 1px at 37% 72%,var(--ab-accent) 98%,transparent),radial-gradient(1px 1px at 88% 86%,var(--ab-text) 98%,transparent),radial-gradient(1px 1px at 55% 14%,var(--ab-accent-hi) 98%,transparent);background-size:370px 310px}
body>*{position:relative;z-index:1}
.app-shell,.workspace{background:transparent!important}
.sidebar,.card,.panel,.box,.hero,.metric,.extra-box,.metric-pill,.profile-setting,.profile,.carrier-tools,.client{background:var(--ab-panel)!important;border-color:var(--ab-line)!important;backdrop-filter:blur(8px) saturate(108%);-webkit-backdrop-filter:blur(8px) saturate(108%);box-shadow:0 10px 28px rgba(0,0,0,.08)}
.sidebar{background:linear-gradient(165deg,var(--ab-panel),color-mix(in srgb,var(--ab-bg) 80%,transparent))!important}
input,select,textarea,.linkbox{background:var(--ab-input)!important;color:var(--ab-text)!important;border-color:var(--ab-line)!important}
button,.btn,a.button,.button-link,.nav-item,
button.primary,.btn.primary,.button-link.primary{background:linear-gradient(135deg,var(--ab-glass),color-mix(in srgb,var(--ab-accent) 16%,transparent))!important;color:var(--ab-accent-hi)!important;border-color:color-mix(in srgb,var(--ab-accent) 58%,transparent)!important}
button:hover,.btn:hover,a.button:hover,.button-link:hover,.nav-item:hover,.profile:hover{border-color:color-mix(in srgb,var(--ab-accent) 68%,transparent)!important;background:color-mix(in srgb,var(--ab-accent) 15%,transparent)!important;transform:translateY(-1px)}
.nav-item.active{color:var(--ab-accent-hi)!important;border-color:var(--ab-line)!important;background:color-mix(in srgb,var(--ab-accent) 14%,transparent)!important;box-shadow:inset -3px 0 var(--ab-accent),0 8px 24px rgba(0,0,0,.08)!important}
.mint,.eyebrow,.brand,.side-brand,.nav-item.active,.profile-open,#status,.section-title{color:var(--ab-accent)!important}
.muted,small,.small,.side-caption,.field,.sub-field label{color:var(--ab-muted)!important}
.badge{color:var(--ab-accent-hi)!important;border-color:var(--ab-line)!important;background:var(--ab-glass)!important}
.gauge{background:conic-gradient(var(--ab-accent) calc(var(--value)*1%),var(--ab-line) 0)!important}.gauge:before{background:var(--ab-bg)!important;border-color:var(--ab-line)!important}
dialog{background:var(--ab-bg)!important;color:var(--ab-text)!important;border-color:var(--ab-line)!important}dialog::backdrop{background:rgba(0,0,0,.48)!important;backdrop-filter:blur(12px)}
#abyssThemeDock{display:inline-flex;align-items:center;gap:8px;max-width:100%;padding:6px 10px;border:1px solid var(--ab-line);border-radius:999px;background:var(--ab-glass);color:var(--ab-text);backdrop-filter:blur(18px) saturate(140%);-webkit-backdrop-filter:blur(18px) saturate(140%);box-shadow:0 8px 28px rgba(0,0,0,.10);font:12px system-ui,sans-serif;white-space:nowrap}
#abyssThemeDock .theme-mark{color:var(--ab-accent);font-size:14px}#abyssThemeSelect{width:auto;max-width:165px;min-width:0;margin:0;padding:4px 19px 4px 5px;border:0!important;outline:none;background:transparent!important;color:var(--ab-text)!important;font:inherit;box-shadow:none!important}#abyssThemeSelect option{background:var(--ab-bg);color:var(--ab-text)}
#abyssThemeDock.floating{position:fixed;top:14px;right:14px;z-index:9999}
@keyframes abyssAtmosphere{0%{background-position:0% 0%}100%{background-position:100% 100%}}@keyframes abyssOrbit{from{transform:rotate(0deg)}to{transform:rotate(360deg)}}
html[data-abyss-theme="angel"] body:before{opacity:.55;background:radial-gradient(circle at 72% 23%,transparent 0 49px,rgba(163,146,111,.27) 50px,transparent 54px),radial-gradient(circle at 72% 23%,transparent 0 82px,rgba(163,146,111,.16) 83px,transparent 85px),radial-gradient(ellipse at 48% 8%,rgba(255,255,255,.94),transparent 52%),radial-gradient(ellipse at 12% 86%,rgba(207,215,232,.60),transparent 40%)}
html[data-abyss-theme="angel"] body:after{opacity:.23;background-image:radial-gradient(1px 1px at 12% 18%,#b29c6b 98%,transparent),radial-gradient(1px 1px at 79% 32%,#a9b4c8 98%,transparent),radial-gradient(1px 1px at 37% 72%,#c1ad7b 98%,transparent)}
html[data-abyss-theme="angel"] .card,html[data-abyss-theme="angel"] .panel,html[data-abyss-theme="angel"] .hero,html[data-abyss-theme="angel"] .sidebar{box-shadow:0 18px 48px rgba(74,77,93,.08),inset 0 1px rgba(255,255,255,.75)}
@media(max-width:700px){#abyssThemeDock{gap:5px;padding:5px 8px}#abyssThemeSelect{max-width:130px;font-size:11px}#abyssThemeDock.floating{top:10px;right:10px}}
@media(prefers-reduced-motion:reduce){body{animation:none!important}body:before{animation:none!important}*,*:before,*:after{transition:none!important}}
.abyss-logo-image{display:block;width:30px;height:30px;flex:0 0 30px;object-fit:cover;object-position:center;border-radius:50%;overflow:hidden;mix-blend-mode:screen;filter:brightness(1.25) contrast(1.12) drop-shadow(0 0 6px rgba(205,210,218,.25))}
.abyss-logo-mark:before{content:"";position:absolute;inset:-2px;border-radius:50%;background:repeating-conic-gradient(from 0deg,rgba(210,213,218,.6) 0deg .55deg,transparent .7deg 3.2deg);mask:radial-gradient(circle,transparent 0 27%,#000 30% 63%,transparent 76%);opacity:.62}
.abyss-brand-row{display:flex;align-items:center;gap:9px;letter-spacing:.14em;min-width:0;overflow:visible}.abyss-brand-row .brand-name{display:grid;gap:3px;min-width:0;overflow:visible;line-height:1.35}.abyss-brand-row small{font-size:9px;letter-spacing:.18em;opacity:.8;line-height:1.5}.side-brand.abyss-brand-row{gap:10px;min-height:56px;padding-inline:10px;overflow:visible}.side-brand .abyss-logo-image{width:40px;height:40px;flex:0 0 40px}.side-brand .abyss-logo-mark{display:block;width:30px;height:30px;flex:0 0 30px;border-radius:50%;position:relative}.side-brand .brand-name{white-space:nowrap;font-size:12px;letter-spacing:.09em}.side-brand .brand-name small{font-size:8px;letter-spacing:.16em}.login-brand{justify-content:center;margin:8px 0 22px;font-size:14px}.login-brand .abyss-logo-image{width:56px;height:56px;flex-basis:56px}.login-brand .abyss-logo-mark:before{inset:-4px}
#abyssThemeDock{box-shadow:none!important;backdrop-filter:none!important;background:var(--ab-panel)!important}
#abyssParticleCanvas{position:fixed!important;inset:0;width:100%;height:100%;pointer-events:none;z-index:0!important;opacity:.68}
.sidebar-quick-actions{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin:16px 4px 6px;padding-top:14px;border-top:1px solid var(--ab-line)}.sidebar-quick-actions button{min-width:0;min-height:38px;padding:8px 7px;border:1px solid var(--ab-line);border-radius:10px;background:var(--ab-glass);color:var(--ab-text);font:inherit;font-size:11px;white-space:normal;overflow-wrap:anywhere}.sidebar-quick-actions button[data-i18n="changePassword"]{grid-column:1/-1}.sidebar-quick-actions .sidebar-logout{border-color:#583434;color:#e2aaaa;background:linear-gradient(145deg,#211414,#110c0c)}.abyss-utility-links{display:flex;align-items:center;gap:7px;flex-wrap:wrap;margin-top:16px;margin-bottom:12px}
.abyss-utility-links a{display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:8px 10px;min-height:34px;border:1px solid var(--ab-line);border-radius:10px;background:var(--ab-glass);color:var(--ab-muted);font-size:11px;text-decoration:none;transition:border-color .16s ease,color .16s ease}
.abyss-utility-links a:hover{border-color:var(--ab-accent);color:var(--ab-text)}
.help-dot{display:inline-grid;place-items:center;width:17px;height:17px;margin-inline-start:5px;border:1px solid var(--ab-line);border-radius:50%;font-size:10px;color:var(--ab-accent);cursor:help;vertical-align:middle}
.client .actions button{min-width:38px;padding:7px 9px;font-size:12px}
.copy-icon-btn{width:38px;min-width:38px!important;padding:6px!important}
.copy-icon-btn.copied{color:#72d7a0!important;border-color:#72d7a0!important}
#usageSparkline{width:100%;height:88px;display:block}.workspace .stats>.card{min-width:0;max-width:100%}.workspace .stats>.card .num{min-width:0;max-width:100%;overflow-wrap:anywhere;word-break:normal;line-height:1.35}#dashboardTraffic{display:block;width:100%;min-width:0;max-width:100%;font-size:clamp(18px,2vw,26px)!important;letter-spacing:-.035em;line-height:1.3;direction:ltr;unicode-bidi:isolate;text-align:right;overflow-wrap:anywhere}.side-brand .abyss-logo-image{filter:drop-shadow(0 0 7px rgba(205,210,218,.28))}
@media(min-width:851px){.app-shell{width:100%;max-width:none;grid-template-columns:260px minmax(0,1fr)}.workspace{width:100%;max-width:none;padding-inline:clamp(20px,2.2vw,42px)}.workspace>section.card,.workspace>.stats{width:100%}}
@media(max-width:850px){.abyss-utility-links a{min-height:40px}.workspace{max-width:100%}.sidebar{backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px)}}
@media(prefers-reduced-motion:reduce){#abyssParticleCanvas{display:none!important}}

/* Use the exact user-approved AbyssTunnel image, including compact sidebar and subscription marks. */
.abyss-logo-mark{background-image:url('/brand/abyss-tunnel-logo.jpg')!important;background-size:150% 150%!important;background-position:center top!important;background-repeat:no-repeat!important;background-color:#050505!important;overflow:hidden!important}
.abyss-logo-mark:before{content:none!important;display:none!important}
</style>"""
ABYSS_THEME_POLISH_CSS = r"""<style id="abyss-theme-polish">
:root{--ab-radius-xl:25px;--ab-radius-lg:20px;--ab-radius-md:14px;--ab-radius-sm:11px;--ab-motion:.24s}
html{scroll-behavior:smooth;scroll-padding-top:20px}
body{background-image:radial-gradient(ellipse at 12% 8%,color-mix(in srgb,var(--ab-accent) 10%,transparent),transparent 36%),radial-gradient(ellipse at 88% 72%,var(--ab-glow),transparent 43%),radial-gradient(ellipse at 48% 110%,color-mix(in srgb,var(--ab-text) 4%,transparent),transparent 48%),linear-gradient(145deg,var(--ab-bg),color-mix(in srgb,var(--ab-bg) 82%,var(--ab-accent) 4%));background-size:160% 160%;animation:abyssGlowDrift 38s ease-in-out infinite alternate}
body:before{opacity:.43}
body:after{opacity:.13;background-size:370px 310px}
@keyframes abyssGlowDrift{0%{background-position:0% 0%}50%{background-position:65% 25%}100%{background-position:100% 100%}}
.card,.panel,.box,.section,.stat,.metric,.hero,.extra-box,.metric-pill,.profile-setting,.profile,.app,.client,.client-card,.section-head,.api-key-row{border-radius:var(--ab-radius-lg)!important;border-color:var(--ab-line)!important;background:linear-gradient(145deg,color-mix(in srgb,var(--ab-panel) 92%,var(--ab-accent) 3%),var(--ab-panel))!important;box-shadow:0 16px 42px rgba(0,0,0,.10),inset 0 1px 0 color-mix(in srgb,var(--ab-text) 5%,transparent)!important;transition:background var(--ab-motion) ease,border-color var(--ab-motion) ease,box-shadow var(--ab-motion) ease,transform var(--ab-motion) ease}
.card,.panel,.box,.hero,.extra-box,.metric,.metric-pill,.profile-setting,.profile,.app,.client,.client-card{backdrop-filter:blur(20px) saturate(125%);-webkit-backdrop-filter:blur(20px) saturate(125%)}
.card:hover,.panel:hover,.box:hover,.profile:hover,.app:hover,.client-card:hover{border-color:color-mix(in srgb,var(--ab-accent) 34%,var(--ab-line))!important;box-shadow:0 18px 46px rgba(0,0,0,.13),0 0 24px color-mix(in srgb,var(--ab-glow) 70%,transparent)!important}
.stats>.card:first-child,.stats>.card:nth-child(3),.hero,.subscription-hero,.usage-card,.highlight,.featured,.metric-pill{background:radial-gradient(ellipse at 95% 0%,color-mix(in srgb,var(--ab-accent) 12%,transparent),transparent 62%),linear-gradient(145deg,color-mix(in srgb,var(--ab-panel) 86%,var(--ab-accent) 6%),var(--ab-panel))!important;border-color:color-mix(in srgb,var(--ab-accent) 32%,var(--ab-line))!important;box-shadow:0 16px 42px rgba(0,0,0,.12),0 0 28px color-mix(in srgb,var(--ab-glow) 55%,transparent),inset 0 1px 0 color-mix(in srgb,var(--ab-text) 7%,transparent)!important}
.sidebar{border-radius:0!important;box-shadow:inset -1px 0 color-mix(in srgb,var(--ab-line) 80%,transparent),10px 0 42px rgba(0,0,0,.08)!important}
.section-heading,.section-title,.section-head h2{letter-spacing:-.015em}
.section-title:before,.section-heading:before,.section-head h2:before{content:"";display:inline-block;width:4px;height:1em;margin-left:10px;vertical-align:-.13em;border-radius:99px;background:var(--ab-accent);box-shadow:0 0 14px var(--ab-glow)}
button,.btn,a.button,.button-link,.nav-item,
button:hover,.btn:hover,a.button:hover,.button-link:hover,.nav-item:hover,.profile:hover{transform:translateY(-1px)}
button.primary,.btn.primary,.button-link.primary{box-shadow:0 8px 24px color-mix(in srgb,var(--ab-glow) 80%,transparent),inset 0 1px 0 rgba(255,255,255,.08)!important}
input,select,textarea,.linkbox{border-radius:13px!important;min-height:42px;transition:border-color var(--ab-motion) ease,box-shadow var(--ab-motion) ease,background var(--ab-motion) ease}
input:focus,select:focus,textarea:focus,.linkbox:focus{border-color:color-mix(in srgb,var(--ab-accent) 68%,var(--ab-line))!important;box-shadow:0 0 0 3px color-mix(in srgb,var(--ab-accent) 13%,transparent)!important;outline:none}
:focus-visible{outline:2px solid var(--ab-accent)!important;outline-offset:3px}
.badge,.pill,.tag{border-radius:999px!important}
dialog{border-radius:25px!important;box-shadow:0 28px 100px rgba(0,0,0,.25),0 0 40px color-mix(in srgb,var(--ab-glow) 55%,transparent)!important}
#abyssThemeDock{border-radius:999px!important}
html[data-abyss-theme="angel"] body:before{opacity:.28}
html[data-abyss-theme="angel"] body:after{opacity:.075}
html[data-abyss-theme="angel"] .card,html[data-abyss-theme="angel"] .panel,html[data-abyss-theme="angel"] .box,html[data-abyss-theme="angel"] .hero,html[data-abyss-theme="angel"] .profile,html[data-abyss-theme="angel"] .app{box-shadow:0 15px 40px rgba(75,79,96,.075),inset 0 1px 0 rgba(255,255,255,.78)!important}
html[data-abyss-theme="angel"] button.primary,html[data-abyss-theme="angel"] .btn.primary,html[data-abyss-theme="angel"] .button-link.primary{color:var(--ab-accent)!important;border-color:color-mix(in srgb,var(--ab-accent) 45%,transparent)!important;background:linear-gradient(135deg,rgba(255,255,255,.85),color-mix(in srgb,var(--ab-accent) 10%,white))!important}
@media(max-width:700px){:root{--ab-radius-xl:22px;--ab-radius-lg:18px}.card,.panel,.box,.hero,.extra-box,.metric,.profile,.app,.client,.client-card{padding:clamp(12px,3.5vw,18px)}button,.btn,a.button,.button-link{min-height:42px}.stats>.card:first-child,.stats>.card:nth-child(3){box-shadow:0 12px 30px rgba(0,0,0,.10),0 0 18px color-mix(in srgb,var(--ab-glow) 50%,transparent)!important}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}body{animation:none!important}*,*:before,*:after{transition:none!important;animation:none!important;scroll-behavior:auto!important}}
.diag-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-top:12px}.diag-item{padding:13px;border:1px solid var(--ab-line);border-radius:15px;background:var(--ab-panel);min-width:0}.diag-item b{display:block;margin-bottom:7px;overflow-wrap:anywhere}.diag-ok{color:#8de8b0}.diag-bad{color:#ffb2b2}
/* Reference-led finish: Abyss is true black/graphite; Angel is ivory with aged gold and silver. */
html[data-abyss-theme="abyss"] body{
 background-image:
  linear-gradient(118deg,transparent 0 18%,rgba(190,194,202,.022) 18.1%,transparent 18.35% 56%,rgba(190,194,202,.028) 56.1%,transparent 56.4%),
  linear-gradient(164deg,transparent 0 38%,rgba(255,255,255,.018) 38.1%,transparent 38.32% 76%,rgba(180,184,192,.02) 76.1%,transparent 76.35%),
  radial-gradient(ellipse at 12% 10%,rgba(185,189,198,.055),transparent 34%),
  radial-gradient(ellipse at 88% 78%,rgba(110,113,120,.045),transparent 38%),
  linear-gradient(145deg,#030303,#09090a 58%,#040404)!important;
 background-size:180% 180%;animation:abyssGlowDrift 42s ease-in-out infinite alternate!important
}
html[data-abyss-theme="abyss"] body:before{
 opacity:.34!important;
 background-image:linear-gradient(128deg,transparent 0 24%,rgba(190,194,202,.055) 24.08%,transparent 24.22% 68%,rgba(190,194,202,.04) 68.08%,transparent 68.24%),radial-gradient(ellipse at 82% 12%,rgba(210,213,220,.07),transparent 42%)!important
}
html[data-abyss-theme="abyss"] .card,
html[data-abyss-theme="abyss"] .panel,
html[data-abyss-theme="abyss"] .hero,
html[data-abyss-theme="abyss"] .metric,
html[data-abyss-theme="abyss"] .profile,
html[data-abyss-theme="abyss"] .client,
html[data-abyss-theme="abyss"] .sidebar{
 border-color:rgba(174,178,187,.19)!important;
 background:linear-gradient(145deg,rgba(20,20,22,.96),rgba(8,8,9,.97))!important;
 box-shadow:0 20px 55px rgba(0,0,0,.30),inset 0 1px 0 rgba(255,255,255,.035)!important
}
html[data-abyss-theme="abyss"] .mint,
html[data-abyss-theme="abyss"] .brand,
html[data-abyss-theme="abyss"] .side-brand,
html[data-abyss-theme="abyss"] .nav-item.active,
html[data-abyss-theme="abyss"] .section-title,
html[data-abyss-theme="abyss"] .profile-open{color:#d0d2d7!important}
html[data-abyss-theme="abyss"] button.primary,
html[data-abyss-theme="abyss"] .btn.primary,
html[data-abyss-theme="abyss"] .button-link.primary{
 color:#f0f0f2!important;border-color:rgba(196,199,205,.42)!important;
 background:linear-gradient(145deg,rgba(225,227,232,.13),rgba(95,97,103,.08))!important
}
html[data-abyss-theme="abyss"] .nav-item.active{box-shadow:inset -3px 0 #c4c7cd,0 8px 24px rgba(0,0,0,.15)!important}
html[data-abyss-theme="abyss"] .abyss-logo-mark:before{background:repeating-conic-gradient(from 0deg,rgba(213,216,222,.7) 0deg .55deg,transparent .7deg 3.2deg)}
html[data-abyss-theme="angel"] body{
 background-image:linear-gradient(122deg,transparent 0 20%,rgba(174,151,104,.045) 20.1%,transparent 20.3% 62%,rgba(172,179,193,.055) 62.1%,transparent 62.35%),radial-gradient(ellipse at 78% 5%,rgba(255,255,255,.98),transparent 44%),radial-gradient(ellipse at 12% 86%,rgba(209,214,225,.46),transparent 42%),linear-gradient(145deg,#faf9f5,#efede6 68%,#f8f7f2)!important
}
html[data-abyss-theme="angel"] body:before{
 opacity:.4!important;background-image:linear-gradient(128deg,transparent 0 25%,rgba(170,146,99,.10) 25.08%,transparent 25.22% 70%,rgba(164,174,190,.12) 70.08%,transparent 70.24%),radial-gradient(ellipse at 76% 20%,rgba(255,255,255,.95),transparent 52%)!important
}
html[data-abyss-theme="angel"] .card,
html[data-abyss-theme="angel"] .panel,
html[data-abyss-theme="angel"] .hero,
html[data-abyss-theme="angel"] .metric,
html[data-abyss-theme="angel"] .profile,
html[data-abyss-theme="angel"] .client,
html[data-abyss-theme="angel"] .sidebar{
 border-color:rgba(160,139,97,.24)!important;
 background:linear-gradient(145deg,rgba(255,255,253,.98),rgba(247,245,238,.97))!important;
 box-shadow:0 18px 48px rgba(91,83,65,.09),inset 0 1px 0 rgba(255,255,255,.94)!important
}
html[data-abyss-theme="angel"] .mint,
html[data-abyss-theme="angel"] .brand,
html[data-abyss-theme="angel"] .side-brand,
html[data-abyss-theme="angel"] .nav-item.active,
html[data-abyss-theme="angel"] .section-title,
html[data-abyss-theme="angel"] .profile-open{color:#9d875d!important}
html[data-abyss-theme="angel"] button.primary,
html[data-abyss-theme="angel"] .btn.primary,
html[data-abyss-theme="angel"] .button-link.primary{
 color:#887249!important;border-color:rgba(164,141,95,.4)!important;
 background:linear-gradient(145deg,rgba(255,255,255,.98),rgba(228,218,193,.35))!important
}
html[data-abyss-theme="angel"] .nav-item.active{box-shadow:inset -3px 0 #b5a071,0 8px 24px rgba(100,90,67,.06)!important}
html[data-abyss-theme="angel"] input,
html[data-abyss-theme="angel"] select,
html[data-abyss-theme="angel"] textarea,
html[data-abyss-theme="angel"] .linkbox{background:rgba(255,255,252,.98)!important;border-color:rgba(160,139,97,.25)!important}
html[data-abyss-theme="angel"] .abyss-logo-mark{background:radial-gradient(circle at center,#f6f4ed 0 27%,transparent 29%)}
html[data-abyss-theme="angel"] .abyss-logo-mark:before{background:repeating-conic-gradient(from 0deg,rgba(166,144,100,.72) 0deg .55deg,transparent .7deg 3.2deg)}
/* Login and subscription pages use the same theme tokens as the dashboard. */
html[data-abyss-theme="abyss"] body:has(.login-brand) .card{
 background:linear-gradient(150deg,rgba(19,19,21,.98),rgba(5,5,6,.98))!important;border-color:rgba(174,178,187,.22)!important
}
html[data-abyss-theme="abyss"] body:has(.login-brand) button{
 color:#f0f0f2!important;background:linear-gradient(145deg,rgba(225,227,232,.14),rgba(95,97,103,.08))!important;border:1px solid rgba(196,199,205,.38)!important
}
html[data-abyss-theme="angel"] body:has(.login-brand) .card{
 background:linear-gradient(150deg,rgba(255,255,253,.99),rgba(245,242,233,.98))!important;border-color:rgba(160,139,97,.25)!important
}
html[data-abyss-theme="angel"] body:has(.login-brand) button{
 color:#887249!important;background:linear-gradient(145deg,#fff,#e8dfca)!important;border:1px solid rgba(164,141,95,.4)!important
}
@media(max-width:700px){
 body{animation:none!important;background-size:100% 100%!important}
 #abyssParticleCanvas{opacity:.2!important}
 .card,.panel,.hero,.metric,.profile,.client{backdrop-filter:none!important;-webkit-backdrop-filter:none!important}
}

/* Bidi-safe data amounts on the subscription panel. */
.usage-detail b{direction:ltr!important;unicode-bidi:isolate!important;display:block!important;text-align:left!important}

.top .tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.top .toolbar-icon,.top #langBtn,#menuToggle{box-sizing:border-box;min-width:42px;height:42px;padding:0 12px;display:inline-flex;align-items:center;justify-content:center;gap:7px;border:1px solid var(--ab-line)!important;border-radius:13px!important;background:color-mix(in srgb,var(--ab-panel) 94%,var(--ab-accent) 4%)!important;color:var(--ab-text)!important;font-size:14px;font-weight:700;box-shadow:inset 0 1px 0 color-mix(in srgb,var(--ab-text) 6%,transparent),0 6px 18px rgba(0,0,0,.08)!important}
.top .toolbar-icon{width:42px;padding:0!important}
.top .toolbar-icon svg{width:18px;height:18px}
.top .toolbar-icon:hover,.top #langBtn:hover,#menuToggle:hover{border-color:color-mix(in srgb,var(--ab-accent) 58%,var(--ab-line))!important;background:color-mix(in srgb,var(--ab-panel) 84%,var(--ab-accent) 10%)!important}
.top .account-badge{min-height:42px;border:1px solid var(--ab-line);border-radius:13px;background:var(--ab-glass);padding:5px 10px}
#menuToggle{border-radius:13px!important;background:var(--ab-panel)!important;color:var(--ab-text)!important;border-color:var(--ab-line)!important}
.dashboard-resource-gauges{margin:0 0 14px}
.dashboard-resource-gauges .section-head{display:flex;align-items:center;justify-content:space-between;gap:10px}
.dashboard-resource-gauges .section-head h2{margin:0;font-size:16px}
.dashboard-resource-gauges>p{color:var(--ab-muted);font-size:12px;line-height:1.8}
.gauge{background:conic-gradient(var(--ab-accent) calc(var(--value)*1%),var(--ab-line) 0)!important}
.gauge:before{background:var(--ab-panel)!important;border-color:var(--ab-line)!important}
.gauge span{color:var(--ab-text)!important}
@media(max-width:850px){.top .tools{gap:6px}.top .toolbar-icon,.top #langBtn,#menuToggle{min-width:40px;height:40px}.top .toolbar-icon{width:40px}}
</style>"""
ABYSS_LOGIN_RESPONSIVE_CSS = r"""<style id="abyss-login-responsive">
/* Login-only responsive contract: predictable sizing, safe areas, and natural vertical scrolling. */
html{overflow-x:hidden!important}
body.login-page{
 display:block!important;width:100%!important;min-width:0!important;min-height:100svh!important;
 margin:0!important;padding:0!important;overflow-x:hidden!important;overflow-y:auto!important;
 overscroll-behavior-y:contain!important;
}
body.login-page .login-layout{
 display:grid!important;grid-template-columns:minmax(0,1.05fr) minmax(350px,.95fr)!important;
 align-items:center!important;justify-items:stretch!important;align-content:safe center!important;
 gap:clamp(22px,4vw,64px)!important;width:min(1380px,100%)!important;max-width:100%!important;
 min-width:0!important;min-height:100svh!important;height:auto!important;margin:0 auto!important;
 padding:clamp(20px,4vh,48px) clamp(18px,4vw,58px)!important;box-sizing:border-box!important;
}
body.login-page .login-layout>.card{
 width:min(560px,100%)!important;max-width:560px!important;min-width:0!important;
 margin:0!important;justify-self:center!important;align-self:center!important;box-sizing:border-box!important;
}
body.login-page .login-layout>.card form,
body.login-page .login-layout>.card .login-input-wrap{width:100%!important;min-width:0!important;max-width:100%!important}
body.login-page .login-layout>.card .login-input-wrap input{
 width:100%!important;min-width:0!important;max-width:100%!important;font-size:16px!important;
}
body.login-page .login-layout>.card input:not([type="checkbox"]){min-height:48px!important}
body.login-page .login-layout>.card form>button[type="submit"]{min-height:48px!important}
body.login-page .login-layout>.card h1{max-width:100%;overflow-wrap:anywhere;line-height:1.55}
body.login-page .login-reference-footer{pointer-events:auto!important;max-width:calc(100vw - 32px)!important}
@media(max-width:1100px){
 html body.login-page .login-layout{
  grid-template-columns:minmax(0,1fr)!important;grid-template-rows:auto auto!important;
  justify-items:center!important;align-content:safe center!important;
  gap:0!important;padding:clamp(18px,4vh,40px) max(16px,env(safe-area-inset-right)) max(18px,env(safe-area-inset-bottom)) max(16px,env(safe-area-inset-left))!important;
 }
 html body.login-page .login-visual{display:none!important}
 html body.login-page .login-layout>.card{
  grid-column:1!important;grid-row:1!important;width:min(460px,100%)!important;max-width:460px!important;
 }
 html body.login-page .login-reference-footer{
  grid-column:1!important;grid-row:2!important;justify-self:center!important;align-self:start!important;
  position:relative!important;left:auto!important;right:auto!important;bottom:auto!important;top:auto!important;
  width:min(560px,100%)!important;max-width:100%!important;margin:14px auto 0!important;
  justify-content:space-between!important;gap:12px!important;flex-wrap:wrap!important;
 }
 html body.login-page .login-reference-footer .login-footer-links{display:flex!important;flex-wrap:wrap!important;gap:9px!important;min-width:0!important}
 html body.login-page .login-reference-footer a{font-size:10px!important;white-space:nowrap!important}
}
@media(max-width:700px){
 html body.login-page .login-layout{
  min-height:100svh!important;padding-top:max(18px,env(safe-area-inset-top))!important;
  padding-right:max(12px,env(safe-area-inset-right))!important;
  padding-left:max(12px,env(safe-area-inset-left))!important;
  padding-bottom:max(20px,env(safe-area-inset-bottom))!important;
  align-content:safe center!important;
 }
 body.login-page .login-layout>.card{
  width:min(440px,100%)!important;max-width:440px!important;padding:clamp(19px,5vw,25px)!important;
  border-radius:21px!important;
 }
 body.login-page .login-layout>.card .login-brand{margin:0 auto 20px!important}
 body.login-page .login-layout>.card h1{font-size:clamp(24px,7vw,32px)!important}
 body.login-page .login-extra-row{gap:10px!important;line-height:1.8}
 body.login-page .login-reference-footer{font-size:9px!important}
 body.login-page .login-reference-footer .login-footer-links{gap:8px!important}
 body.login-page .login-reference-footer a{font-size:9px!important}
}
@media(max-width:380px){
 body.login-page .login-layout>.card{padding:19px 15px!important}
 body.login-page .login-reference-footer{flex-direction:column!important;align-items:flex-start!important}
 body.login-page .login-reference-footer .login-footer-brand{text-align:left!important}
}
@media(orientation:landscape) and (max-height:520px) and (max-width:1100px){
 body.login-page .login-layout{align-content:start!important;padding-top:max(12px,env(safe-area-inset-top))!important}
 body.login-page .login-layout>.card{padding:18px 20px!important}
 body.login-page .login-layout>.card .login-brand{margin-bottom:12px!important}
 body.login-page .login-layout>.card form{margin-top:14px!important}
}
@media(prefers-reduced-motion:reduce){
 body.login-page *,body.login-page *:before,body.login-page *:after{scroll-behavior:auto!important;animation:none!important;transition:none!important}
}
</style>"""
ABYSS_THEME_JS = r"""<script id="abyss-theme-controller">(()=>{const presets={abyss:'Abyss · مشکی و خاکستری',angel:'Angel · سفید و طلایی کمرنگ',graphite:'Graphite · خاکستری ساده',slate:'Slate · ذغالی ساده',ocean:'Ocean · آبی ساده',emerald:'Emerald · سبز ساده',paper:'Paper · روشن ساده'};let saved='abyss';try{saved=localStorage.getItem('abyss-visual-theme')||'abyss'}catch(e){}if(!presets[saved])saved='abyss';const apply=t=>{if(!presets[t])t='abyss';document.documentElement.dataset.abyssTheme=t;try{localStorage.setItem('abyss-visual-theme',t)}catch(e){}const meta=document.querySelector('meta[name="theme-color"]');if(meta)meta.content=(t==='angel'||t==='paper')?(t==='angel'?'#f4f3ef':'#f3f4f5'):t==='slate'?'#121820':t==='graphite'?'#111214':t==='ocean'?'#071216':t==='emerald'?'#0c130e':'#050505'};apply(saved);const init=()=>{if(document.getElementById('abyssThemeDock'))return;const dock=document.createElement('label');dock.id='abyssThemeDock';dock.innerHTML='<span class="theme-mark" aria-hidden="true">◉</span><span>تم</span><select id="abyssThemeSelect" aria-label="انتخاب تم">'+Object.entries(presets).map(([k,v])=>'<option value="'+k+'">'+v+'</option>').join('')+'</select>';const tools=document.querySelector('.top .tools');const shellHeader=document.querySelector('.shell>.top');const target=tools||(!shellHeader?document.querySelector('.top'):null);if(target)target.appendChild(dock);else{dock.classList.add('floating');document.body.appendChild(dock)}const select=dock.querySelector('select');select.value=document.documentElement.dataset.abyssTheme;select.addEventListener('change',()=>apply(select.value));if(!document.getElementById('abyssParticleCanvas')){const reduceMotion=matchMedia('(prefers-reduced-motion: reduce)').matches;const canvas=document.createElement('canvas');canvas.id='abyssParticleCanvas';canvas.setAttribute('aria-hidden','true');document.body.prepend(canvas);const ctx=canvas.getContext('2d',{alpha:true});if(ctx){let w=0,h=0,points=[],raf=0,dirty=true;const resize=()=>{const coarse=matchMedia('(pointer:coarse), (max-width:700px)').matches;const dpr=Math.min(devicePixelRatio||1,coarse?1:1.25);w=innerWidth;h=innerHeight;canvas.width=Math.floor(w*dpr);canvas.height=Math.floor(h*dpr);canvas.style.width=w+'px';canvas.style.height=h+'px';ctx.setTransform(dpr,0,0,dpr,0,0);const count=Math.min(coarse?28:56,Math.max(coarse?16:28,Math.round(w*h/(coarse?30000:26000))));points=Array.from({length:count},()=>{const a=.14+Math.random()*.22;return{x:Math.random()*w,y:Math.random()*h,r:.45+Math.random()*.7,a,dx:(Math.random()-.5)*.08,dy:(Math.random()-.5)*.08,ix:0,iy:0,baseA:a}});dirty=true};let ripple=null,lastPaint=0,lastInteractionAt=-Infinity;const paint=(now=0)=>{raf=0;const frameInterval=now-lastInteractionAt<1800?24:40;if(now-lastPaint<frameInterval){if(!reduceMotion&&document.visibilityState==='visible'&&!window.__voidVisualCapturePaused)raf=requestAnimationFrame(paint);return}lastPaint=now;ctx.clearRect(0,0,w,h);const theme=document.documentElement.dataset.abyssTheme;const light=theme==='angel'||theme==='paper';for(const p of points){p.x+=p.dx+p.ix;p.y+=p.dy+p.iy;p.ix*=.91;p.iy*=.91;p.a+=(p.baseA-p.a)*.025;if(p.x<0||p.x>w)p.dx*=-1;if(p.y<0||p.y>h)p.dy*=-1;ctx.beginPath();ctx.fillStyle=light?'rgba(145,130,99,'+p.a*.38+')':'rgba(195,199,207,'+p.a+')';ctx.arc(p.x,p.y,p.r,0,Math.PI*2);ctx.fill()}if(ripple){ripple.r+=2.2;ripple.a*=.965;if(ripple.a<.025){ripple=null}else{ctx.beginPath();ctx.strokeStyle=light?'rgba(166,148,108,'+ripple.a+')':'rgba(195,199,207,'+ripple.a+')';ctx.lineWidth=1;ctx.arc(ripple.x,ripple.y,ripple.r,0,Math.PI*2);ctx.stroke()}}if(!reduceMotion&&document.visibilityState==='visible'&&!window.__voidVisualCapturePaused)raf=requestAnimationFrame(paint)};resize();addEventListener('resize',()=>{cancelAnimationFrame(raf);resize()},{passive:true});document.addEventListener('visibilitychange',()=>{if(!reduceMotion&&document.visibilityState==='visible'&&!window.__voidVisualCapturePaused&&!raf)raf=requestAnimationFrame(paint);else if((document.visibilityState!=='visible'||window.__voidVisualCapturePaused)&&raf){cancelAnimationFrame(raf);raf=0}},{passive:true});const respond=(x,y)=>{lastInteractionAt=performance.now();ripple={x,y,r:reduceMotion?14:2,a:.34};for(const p of points){const dx=p.x-x,dy=p.y-y,d=Math.hypot(dx,dy);if(d>0&&d<190){const force=(1-d/190)*.48;p.ix+=dx/d*force;p.iy+=dy/d*force;p.a=Math.min(.58,p.a+.18)}}if(!raf&&document.visibilityState==='visible'&&!window.__voidVisualCapturePaused)raf=requestAnimationFrame(paint)};document.addEventListener('pointerdown',e=>respond(e.clientX,e.clientY),{passive:true});document.addEventListener('pointermove',e=>{if(e.pointerType!=='touch'&&e.pointerType!=='pen'&&e.buttons===0)return;const x=e.clientX,y=e.clientY;lastInteractionAt=performance.now();for(const p of points){const dx=p.x-x,dy=p.y-y,d=Math.hypot(dx,dy);if(d>0&&d<150){const force=(1-d/150)*.28;p.ix+=dx/d*force;p.iy+=dy/d*force;p.a=Math.min(.58,p.a+.12)}}if(!raf&&document.visibilityState==='visible'&&!window.__voidVisualCapturePaused)raf=requestAnimationFrame(paint)},{passive:true});if(!window.PointerEvent)document.addEventListener('click',e=>respond(e.clientX,e.clientY),{passive:true});raf=requestAnimationFrame(paint)}}};if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init,{once:true});else init()})();</script>"""
ABYSS_TOUCH_RESPONSIVE_CSS = r"""<style id="void-touch-responsive-polish">
@keyframes voidAmbientDrift{0%{transform:translate3d(-1.1%,-.6%,0) scale(1)}100%{transform:translate3d(1.1%,.6%,0) scale(1.025)}}
@keyframes voidStarsDrift{0%{transform:translate3d(.6%,-.4%,0)}100%{transform:translate3d(-.6%,.4%,0)}}
html body{background-size:100% 100%!important;background-attachment:fixed!important;animation:none!important}
html body:before{inset:-12vh -12vw!important;background-size:100% 100%!important;animation:voidAmbientDrift 56s ease-in-out infinite alternate!important;will-change:transform}
html body:after{inset:-12vh -12vw!important;background-size:460px 390px!important;animation:voidStarsDrift 88s linear infinite!important;will-change:transform}
#abyssParticleCanvas{display:block!important;position:fixed!important;inset:0!important;width:100vw!important;height:100vh!important;height:100dvh!important;pointer-events:none!important;z-index:0!important;opacity:.40!important}
@media(max-width:700px),(pointer:coarse){html body{background-size:210% 210%!important;animation-duration:68s!important}html body:before{animation-duration:82s!important;opacity:.19!important}html body:after{animation-duration:100s!important;opacity:.10!important}#abyssParticleCanvas{opacity:.30!important}}
html.void-touch-compact body{width:100%!important;overflow-x:hidden!important}
html.void-touch-compact body main.app-shell{display:block!important;grid-template-columns:minmax(0,1fr)!important;width:100%!important;max-width:100%!important;min-width:0!important;margin:0!important;overflow-x:clip!important}
html.void-touch-compact body main.app-shell>aside.sidebar{position:fixed!important;top:0!important;right:0!important;left:auto!important;bottom:0!important;width:min(300px,86vw)!important;height:100vh!important;height:100dvh!important;max-height:100dvh!important;transform:translateX(105%)!important;transition:transform .22s ease!important;z-index:1000!important;overflow-x:hidden!important;overflow-y:auto!important;overscroll-behavior:contain!important}
html.void-touch-compact body main.app-shell>aside.sidebar.open{transform:translateX(0)!important}
html.void-touch-compact body main.app-shell>#menuToggle{display:inline-flex!important;position:fixed!important;top:calc(env(safe-area-inset-top) + 10px)!important;left:calc(env(safe-area-inset-left) + 10px)!important;right:auto!important;bottom:auto!important;z-index:1100!important;margin:0!important;min-width:44px!important;min-height:44px!important;padding:10px!important;align-items:center!important;justify-content:center!important;touch-action:manipulation!important}
html.void-touch-compact body main.app-shell>.workspace{display:flex!important;flex-direction:column!important;align-items:stretch!important;gap:12px!important;width:100%!important;max-width:100%!important;min-width:0!important;margin:0!important;padding:68px 12px 28px!important;overflow-wrap:anywhere!important}
html.void-touch-compact body main.app-shell>.workspace>*{width:100%!important;max-width:100%!important;min-width:0!important;grid-column:auto!important;grid-row:auto!important}
html.void-touch-compact body main.app-shell>.workspace>.stats{display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:9px!important}
html.void-touch-compact body main.app-shell>.workspace .fields{grid-template-columns:minmax(0,1fr)!important}
html.void-touch-compact body main.app-shell>.workspace .top{flex-wrap:wrap!important;gap:9px!important}
html.void-touch-compact body main.app-shell>.workspace .top .tools{display:flex!important;flex-wrap:wrap!important;gap:7px!important;max-width:100%!important}
html.void-touch-compact body main.app-shell>.workspace .top .tools button{flex:1 1 42%!important;min-width:115px!important}
html.void-touch-compact body main.app-shell>.workspace .client{flex-wrap:wrap!important}
html.void-touch-compact body main.app-shell>.workspace table{display:block!important;max-width:100%!important;overflow-x:auto!important}
html.void-touch-compact body .login-layout{display:grid!important;grid-template-columns:minmax(0,1fr)!important;gap:18px!important;width:100%!important;max-width:600px!important;min-height:100dvh!important;height:auto!important;margin-inline:auto!important;padding:18px 14px!important;align-content:start!important}
html.void-touch-compact body:has(.login-layout){overflow-x:hidden!important;overflow-y:auto!important}
html.void-touch-compact body .login-visual .visual-orbit{width:min(140px,34vw)!important;margin:8px auto 18px!important}
@media(prefers-reduced-motion:reduce){html body,html body:before,html body:after{animation:none!important;scroll-behavior:auto!important}#abyssParticleCanvas{display:block!important;opacity:.18!important}}
</style>"""
ABYSS_UX_FINAL_CSS = r"""<style id="abyss-ux-final">
html[data-abyss-theme] body main.app-shell>.workspace>.card,
html[data-abyss-theme] body main.app-shell>.workspace>.stats>.card,
html[data-abyss-theme] body main.app-shell>.workspace #dashboardUsageCard,
html[data-abyss-theme] body main.app-shell>.workspace #panelHealthCard,
html[data-abyss-theme] body main.app-shell>.workspace #dashboardQuickCard,
html[data-abyss-theme] body main.app-shell>.workspace #dashboardActivityCard,
html[data-abyss-theme] body main.app-shell>.workspace #clientDetailsPanel,
html[data-abyss-theme] body main.app-shell>aside.sidebar{
 background:linear-gradient(145deg,color-mix(in srgb,var(--ab-panel) 92%,var(--ab-accent) 3%),var(--ab-panel))!important;
 color:var(--ab-text)!important;border-color:var(--ab-line)!important
}
html[data-abyss-theme] body main.app-shell>.workspace #dashboardUsageCard .stats>.card,
html[data-abyss-theme] body main.app-shell>.workspace #panelHealthCard .component-status-card,
html[data-abyss-theme] body main.app-shell>.workspace #dashboardQuickCard .quick-detail-row,
html[data-abyss-theme] body main.app-shell>.workspace #dashboardActivityCard .report-event{
 background:var(--ab-glass)!important;color:var(--ab-text)!important;border-color:var(--ab-line)!important
}
@media(min-width:851px){
 html body main.app-shell>aside.sidebar{
  position:sticky!important;top:0!important;align-self:stretch!important;
  height:100vh!important;min-height:100vh!important;max-height:none!important;
  border-bottom:1px solid var(--ab-line)!important;box-sizing:border-box!important;
  background:linear-gradient(180deg,var(--ab-panel),color-mix(in srgb,var(--ab-bg) 88%,transparent))!important
 }
}
html[data-abyss-theme] body .workspace .small,html[data-abyss-theme] body .sidebar .side-caption{color:var(--ab-muted)!important}
html[data-abyss-theme] body main.app-shell .workspace input:not([type=checkbox]):not([type=radio]),html[data-abyss-theme] body main.app-shell .workspace select,html[data-abyss-theme] body main.app-shell .workspace textarea{background:var(--ab-input)!important;color:var(--ab-text)!important;border-color:var(--ab-line)!important}
html[data-abyss-theme] body .workspace button,html[data-abyss-theme] body .workspace .button-link,html[data-abyss-theme] body .sidebar .nav-item,html[data-abyss-theme] body .sidebar .sidebar-quick-actions button{background:var(--ab-glass)!important;color:var(--ab-text)!important;border-color:var(--ab-line)!important}
html[data-abyss-theme] body .workspace button.primary,html[data-abyss-theme] body .workspace .button-link.primary{background:var(--ab-accent-hi)!important;color:var(--ab-bg)!important;border-color:var(--ab-accent)!important}
html[data-abyss-theme] body .sidebar .nav-item.active{background:var(--ab-glow)!important;color:var(--ab-accent-hi)!important;border-color:var(--ab-line)!important}
.sidebar>.side-brand{position:static!important;top:auto!important;z-index:auto!important;flex:0 0 auto!important}
.sidebar-maker{margin-top:auto;padding:14px 9px 2px;border-top:1px solid var(--ab-line);color:var(--ab-muted);font-size:10px;line-height:1.8;text-align:center}
.sidebar-maker b{display:block;color:var(--ab-text);font-size:11px;letter-spacing:.08em}.sidebar-maker small{display:block;letter-spacing:.22em;font-size:9px}
.sidebar-account-caption,.sidebar-quick-caption{margin-top:12px!important}
.sales-bot-guide{display:grid;gap:8px;margin:12px 0 18px;padding:13px 15px;border:1px solid var(--ab-line);border-radius:13px;background:var(--ab-glass);line-height:1.9}
.sales-bot-guide p{margin:0;font-size:12px;color:var(--ab-text);overflow-wrap:anywhere}
.sales-bot-guide code{display:inline-block;direction:ltr;unicode-bidi:isolate;padding:2px 6px;border:1px solid var(--ab-line);border-radius:6px;background:var(--ab-input);font-size:11px}
@media(max-width:850px){
 html body main.app-shell>#menuToggle,html.void-touch-compact body main.app-shell>#menuToggle{position:fixed!important;top:max(12px,env(safe-area-inset-top))!important;left:auto!important;right:max(12px,env(safe-area-inset-right))!important;bottom:auto!important;z-index:10021!important;display:inline-flex!important;align-items:center!important;justify-content:center!important;width:44px!important;min-width:44px!important;height:44px!important;min-height:44px!important;margin:0!important;padding:0!important}
 html body main.app-shell>aside.sidebar>.side-brand{position:static!important;top:auto!important;z-index:auto!important;min-height:54px!important;margin:0 0 6px!important;padding:9px 10px!important}
 html body main.app-shell>.workspace{padding-top:68px!important}
}
@media(max-width:700px){
 html body .workspace #clients .clients-table-scroll{display:block!important;width:100%!important;max-width:100%!important;overflow-x:auto!important;overflow-y:hidden!important;border:1px solid var(--ab-line)!important;border-radius:12px!important;background:var(--ab-panel)!important;-webkit-overflow-scrolling:touch}
 html body .workspace #clients .clients-table{display:table!important;width:100%!important;min-width:840px!important;max-width:none!important;table-layout:auto!important;border-collapse:separate!important;border-spacing:0!important}
 html body .workspace #clients .clients-table thead{display:table-header-group!important}
 html body .workspace #clients .clients-table tbody{display:table-row-group!important}
 html body main.app-shell>.workspace #clients .clients-table tbody tr{display:table-row!important;grid-template:none!important;padding:0!important;border:0!important;border-radius:0!important;background:transparent!important}
 html body .workspace #clients .clients-table th,html body .workspace #clients .clients-table td{display:table-cell!important;min-width:0!important;padding:9px 8px!important;border-bottom:1px solid var(--ab-line)!important;white-space:nowrap!important;vertical-align:middle!important}
 html body .workspace #clients .clients-table .actions{display:grid!important;grid-template-columns:repeat(4,minmax(72px,1fr))!important;gap:5px!important;min-width:315px!important;max-width:350px!important;flex-wrap:initial!important}
 html body .workspace #clients .clients-table .actions .client-action{display:flex!important;align-items:center!important;justify-content:center!important;gap:4px!important;width:auto!important;min-width:0!important;min-height:34px!important;height:auto!important;padding:5px 6px!important;font-size:10px!important;white-space:nowrap!important}
 html body .workspace #clients .clients-table .actions .client-action span:last-child{display:inline!important;font-size:10px!important}
 html body main.app-shell .workspace .clients-layout{display:grid!important;grid-template-columns:minmax(0,1fr)!important;gap:10px!important}
 html body main.app-shell .workspace #clientDetailsPanel{grid-row:2!important;margin-top:0!important}
 html body main.app-shell .workspace .sales-bot-guide{padding:11px!important}
}
@media(min-width:701px) and (max-width:1150px){
 html body .workspace #clients .clients-table-scroll{overflow-x:auto!important;max-width:100%!important}
 html body main.app-shell .workspace .clients-layout{grid-template-columns:minmax(0,1fr)!important}
 html body main.app-shell .workspace #clientDetailsPanel{grid-row:2!important;margin-top:0!important}
}
</style>"""
ABYSS_TOUCH_RESPONSIVE_JS = r"""<script id="void-touch-interaction">
(()=> {
  const root=document.documentElement;
  const fit=()=>{
    try{
      const layoutWidth=Math.round(root.clientWidth||window.innerWidth||0);
      const touch=(navigator.maxTouchPoints>0)||('ontouchstart'in window)||matchMedia('(pointer:coarse)').matches;
      /* Desktop-site mode exposes a wide CSS viewport on a physically narrow screen. */
      root.classList.toggle('void-touch-compact',touch&&layoutWidth>0&&layoutWidth<=850);
    }catch(_){}
  };
  fit();
  addEventListener('resize',fit,{passive:true});
  addEventListener('orientationchange',fit,{passive:true});
  if(window.visualViewport) window.visualViewport.addEventListener('resize',fit,{passive:true});
  const sidebar=document.getElementById('sidebar'),menu=document.getElementById('menuToggle');
  if(sidebar&&menu) document.addEventListener('pointerdown',e=>{
    if(!sidebar.classList.contains('open')||sidebar.contains(e.target)||menu.contains(e.target)) return;
    sidebar.classList.remove('open');
    document.body.classList.remove('abyss-menu-open');
    menu.setAttribute('aria-expanded','false');
  },{passive:true,capture:true});
})();
</script>"""
ABYSS_LAYOUT_REPAIR_CSS = r"""<style id="abyss-layout-repair">
/* Abyss reference-led layout: absolute black, quiet contrast, one section at a time. */
:root{--chart-cpu:#c8cad0;--chart-ram:#8e85b8;--chart-net:#a2b0ba;--ab-bg:#020202;--ab-panel:rgba(13,13,14,.94);--ab-line:rgba(178,181,187,.18);--ab-accent:#b9bbc1;--ab-accent-hi:#f0f0f2;--ab-text:#eeeef0;--ab-muted:#a2a2a7;--ab-glass:rgba(230,230,235,.035);--ab-glow:rgba(180,182,189,.055);--ab-input:rgba(5,5,6,.95)}
html[data-abyss-theme="abyss"]{--ab-bg:#020202;--ab-panel:rgba(13,13,14,.94);--ab-line:rgba(178,181,187,.18);--ab-accent:#b9bbc1;--ab-accent-hi:#f0f0f2;--ab-text:#eeeef0;--ab-muted:#a2a2a7;--ab-glass:rgba(230,230,235,.035);--ab-glow:rgba(180,182,189,.055);--ab-input:rgba(5,5,6,.95)}
html,body{min-height:100%;background-color:#020202!important}
html{scroll-behavior:auto!important;scroll-padding-top:12px}
body{overflow-x:hidden!important;overflow-y:auto!important;background-color:var(--ab-bg)!important;background-image:radial-gradient(ellipse at 22% 8%,rgba(160,163,170,.035),transparent 32%),radial-gradient(ellipse at 82% 76%,rgba(126,128,134,.028),transparent 38%),linear-gradient(145deg,#020202,#070707 58%,#030303)!important;animation:none!important}
body:before{content:"";position:fixed;inset:-5%;z-index:0!important;pointer-events:none;opacity:.36;background-image:linear-gradient(118deg,transparent 0 16%,rgba(200,202,208,.045) 16.08%,transparent 16.24% 43%,rgba(185,188,194,.025) 43.08%,transparent 43.24% 72%,rgba(220,221,225,.035) 72.08%,transparent 72.22%),linear-gradient(164deg,transparent 0 28%,rgba(190,193,199,.027) 28.08%,transparent 28.22% 61%,rgba(210,212,216,.023) 61.08%,transparent 61.25%);background-size:100% 100%;will-change:transform;animation:abyssStreakDrift 34s ease-in-out infinite alternate!important}
body:after{z-index:0!important;opacity:.075}
@keyframes abyssStreakDrift{0%{transform:translate3d(-.7%,-.25%,0)}50%{transform:translate3d(.55%,.4%,0)}100%{transform:translate3d(-.25%,.7%,0)}}
body>*{position:relative;z-index:1}
.app-shell{display:block!important;width:100%!important;max-width:none!important;min-height:100dvh;background:transparent!important}
.workspace{width:100%!important;max-width:1540px!important;margin:0 auto!important;padding:78px clamp(12px,2.4vw,36px) 42px!important;min-width:0}
.sidebar{position:fixed!important;top:0!important;left:0!important;right:auto!important;bottom:0!important;z-index:10011!important;width:min(330px,88vw)!important;height:100dvh!important;overflow-y:auto!important;overscroll-behavior:contain;background:rgba(9,9,10,.97)!important;border-right:1px solid rgba(185,188,194,.2)!important;border-left:0!important;border-radius:0!important;backdrop-filter:blur(16px)!important;-webkit-backdrop-filter:blur(16px)!important;transform:translateX(-105%)!important;transition:transform .22s cubic-bezier(.2,.75,.25,1)!important;box-shadow:18px 0 60px rgba(0,0,0,.32)!important}
.sidebar.open{transform:translateX(0)!important}
#menuToggle{display:inline-flex!important;position:fixed!important;top:14px!important;left:14px!important;right:auto!important;z-index:10021!important;align-items:center!important;justify-content:center!important;gap:9px!important;width:auto!important;min-width:48px!important;min-height:44px!important;margin:0!important;padding:10px 15px!important;border:1px solid rgba(194,197,204,.25)!important;border-radius:14px!important;background:rgba(14,14,15,.93)!important;color:#ececef!important;box-shadow:0 9px 30px rgba(0,0,0,.28)!important;backdrop-filter:blur(12px)!important;-webkit-backdrop-filter:blur(12px)!important;cursor:pointer}
#abyssMenuShade{position:fixed;inset:0;z-index:10010;background:rgba(0,0,0,.56);opacity:0;visibility:hidden;pointer-events:none;transition:opacity .2s ease,visibility .2s ease;backdrop-filter:blur(2px);-webkit-backdrop-filter:blur(2px)}
body.abyss-menu-open #abyssMenuShade{opacity:1;visibility:visible;pointer-events:auto}
body.abyss-menu-open{overflow:hidden}
.nav-item{width:100%;min-height:44px;white-space:normal;line-height:1.5}
.nav-item.active{border-color:rgba(195,198,205,.28)!important;background:rgba(205,207,213,.085)!important;box-shadow:inset 3px 0 #c7c9ce!important}
.top{padding-top:6px}
.section-heading{font-size:clamp(20px,2.2vw,25px)!important}
.stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}
.workspace [data-section-page]{min-width:0;scroll-margin-top:14px}
.workspace .card,.workspace .panel,.workspace .box{background:linear-gradient(145deg,rgba(16,16,17,.96),rgba(8,8,9,.97))!important;border-color:rgba(165,168,175,.16)!important;box-shadow:0 12px 32px rgba(0,0,0,.22),inset 0 1px 0 rgba(255,255,255,.018)!important;backdrop-filter:none!important;-webkit-backdrop-filter:none!important}
.workspace button,.workspace .button-link,.nav-item{backdrop-filter:none!important;-webkit-backdrop-filter:none!important}
.workspace table{width:100%;font-size:13px}
.workspace .client{gap:12px}
.workspace .client-info{min-width:0;overflow-wrap:anywhere}
.workspace input,.workspace select,.workspace textarea{max-width:100%;min-width:0}
.workspace .fields{grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr))}
.workspace .profile-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
.abyss-brand-row{letter-spacing:.12em}
.abyss-logo-svg{display:block;width:48px;height:48px;flex:0 0 48px;filter:drop-shadow(0 0 12px rgba(190,192,199,.13))}
.sidebar .abyss-logo-svg{width:30px;height:30px;flex-basis:30px}
.login-brand .abyss-logo-svg{width:54px;height:54px;flex-basis:54px}
.login-layout{position:relative;display:grid;grid-template-columns:minmax(0,1.05fr) minmax(360px,.95fr);gap:clamp(22px,4vw,64px);align-items:stretch;width:min(1220px,100%);min-height:min(740px,calc(100dvh - 52px));margin:auto;direction:rtl}
.login-visual{position:relative;isolation:isolate;overflow:hidden;display:flex;flex-direction:column;justify-content:center;align-items:flex-start;padding:clamp(28px,5vw,72px);border:1px solid rgba(174,177,184,.12);border-radius:30px;background:linear-gradient(145deg,rgba(13,13,14,.72),rgba(4,4,4,.62));box-shadow:inset 0 1px rgba(255,255,255,.025),0 30px 100px rgba(0,0,0,.26);min-width:0}
.login-visual:before{content:"";position:absolute;inset:-10%;z-index:-1;background:radial-gradient(ellipse at 45% 43%,rgba(185,188,195,.09),transparent 25%),linear-gradient(133deg,transparent 0 37%,rgba(198,200,206,.05) 37.1%,transparent 37.4% 65%,rgba(200,202,208,.035) 65.1%,transparent 65.4%);transform:rotate(-4deg)}
.login-visual .visual-eyebrow{font-size:10px;letter-spacing:.23em;color:#aeb0b6;font-weight:800;direction:ltr}
.login-visual h2{font-size:clamp(30px,4vw,50px);line-height:1.5;letter-spacing:-.035em;margin:24px 0 12px;color:#f0f0f2}
.login-visual p{max-width:410px;line-height:2.05;color:#a7a8ae;font-size:14px}
.login-visual .visual-orbit{width:min(245px,70%);aspect-ratio:1;position:relative;align-self:center;margin:0 auto 40px;border-radius:50%;border:1px solid rgba(185,188,196,.14);box-shadow:0 0 60px rgba(180,183,190,.035),inset 0 0 50px rgba(180,183,190,.025)}
.login-visual .visual-orbit:before,.login-visual .visual-orbit:after{content:"";position:absolute;inset:12%;border:1px solid rgba(188,191,198,.23);border-radius:50%;transform:rotate(-27deg) scaleX(.54)}
.login-visual .visual-orbit:after{inset:22% 35%;border-color:rgba(225,226,230,.48);transform:rotate(21deg) scaleX(1.3);box-shadow:0 0 24px rgba(205,207,214,.08)}
.login-layout>.card{width:100%;max-width:560px;align-self:center;margin:0;padding:clamp(24px,4vw,48px);border-radius:27px;background:linear-gradient(155deg,rgba(17,17,18,.97),rgba(7,7,8,.97))!important;border-color:rgba(179,182,189,.19)!important;box-shadow:0 30px 100px rgba(0,0,0,.37),inset 0 1px rgba(255,255,255,.025)!important;backdrop-filter:none!important}
.login-layout>.card h1{font-size:clamp(28px,3vw,38px);letter-spacing:-.025em}
.login-layout>.card form{margin-top:25px}
.login-layout>.card input{min-height:48px}
.login-layout>.card button{min-height:48px;background:linear-gradient(145deg,#d0d1d5,#9c9ea5)!important;color:#101011!important;border:1px solid rgba(255,255,255,.22)!important;box-shadow:0 10px 28px rgba(180,182,189,.1)!important}
html[data-abyss-theme="angel"] .login-visual,html[data-abyss-theme="paper"] .login-visual{background:linear-gradient(145deg,rgba(255,255,255,.73),rgba(249,246,237,.8));border-color:rgba(166,148,109,.2)}
html[data-abyss-theme="angel"] .login-visual h2,html[data-abyss-theme="paper"] .login-visual h2{color:#3b3529}
html[data-abyss-theme="angel"] .login-visual p,html[data-abyss-theme="paper"] .login-visual p{color:#746d60}
@media(max-width:900px){.login-layout{grid-template-columns:minmax(0,1fr) minmax(310px,.9fr);gap:18px;min-height:calc(100dvh - 36px)}.login-visual{padding:26px}.login-visual .visual-orbit{width:min(190px,70%);margin-bottom:22px}}
@media(max-width:700px){body{overflow:auto!important}.login-layout{display:block;width:min(480px,100%);min-height:0;margin:28px auto 16px;padding:0}.login-visual{display:none}.login-layout>.card{width:100%;max-width:none;padding:24px 20px;border-radius:22px}.login-brand{margin-top:4px}.workspace{padding:70px 12px 30px!important}.stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}.stats>.card{padding:13px!important}.workspace>section.card{padding:15px!important}.workspace .profile-grid{grid-template-columns:1fr}.workspace .fields{grid-template-columns:minmax(0,1fr)}.workspace .top .tools{gap:7px}.workspace .top .tools>*{max-width:100%;flex:0 1 auto}#abyssThemeDock.floating{top:14px;right:10px;left:auto;max-width:calc(100vw - 140px)}#abyssThemeSelect{max-width:95px}}
@media(max-width:390px){.stats{grid-template-columns:minmax(0,1fr)}.workspace{padding-inline:10px!important}.workspace .card{padding:12px!important}#menuToggle{top:10px!important;left:10px!important;right:auto!important}#abyssThemeDock.floating{right:10px;left:auto;top:10px}}
@media(hover:none),(pointer:coarse){.workspace .card,.workspace .panel,.workspace .box,.login-layout>.card{backdrop-filter:none!important;-webkit-backdrop-filter:none!important}.workspace button:hover,.nav-item:hover{transform:none!important}}
/* Reference correction: centered login card over a full-screen black, atmospheric background. */
.login-layout{position:relative!important;isolation:isolate!important;display:grid!important;grid-template-columns:minmax(0,1fr)!important;place-items:center!important;align-content:center!important;gap:0!important;width:100%!important;max-width:none!important;min-height:100dvh!important;margin:0!important;padding:30px 14px!important;direction:rtl!important}
.login-visual{position:fixed!important;inset:0!important;z-index:0!important;display:block!important;pointer-events:none!important;padding:0!important;border:0!important;border-radius:0!important;background:transparent!important;box-shadow:none!important;overflow:hidden!important;backdrop-filter:none!important;-webkit-backdrop-filter:none!important}
.login-visual .visual-eyebrow,.login-visual h2,.login-visual p{display:none!important}
.login-visual .visual-orbit{position:absolute!important;top:4%!important;left:4%!important;width:min(56vw,610px)!important;max-width:none!important;aspect-ratio:1!important;margin:0!important;opacity:.68!important;border-color:rgba(184,187,195,.11)!important;box-shadow:0 0 110px rgba(178,181,190,.03),inset 0 0 80px rgba(178,181,190,.02)!important}
.login-visual .visual-orbit:before{inset:10%!important;border-color:rgba(194,196,202,.13)!important}
.login-visual .visual-orbit:after{inset:24% 39%!important;border-color:rgba(218,220,225,.18)!important;box-shadow:none!important}
.login-layout>.card{position:relative!important;z-index:2!important;align-self:center!important;width:min(432px,calc(100vw - 28px))!important;max-width:432px!important;margin:0 auto!important;padding:clamp(24px,4vw,38px)!important;border-radius:25px!important;background:linear-gradient(155deg,rgba(16,16,17,.93),rgba(6,6,7,.96))!important;border-color:rgba(183,186,192,.21)!important;box-shadow:0 30px 100px rgba(0,0,0,.46),inset 0 1px 0 rgba(255,255,255,.025)!important;backdrop-filter:blur(12px)!important;-webkit-backdrop-filter:blur(12px)!important}
.login-layout>.card .login-brand{margin:0 auto 24px!important}
.login-layout>.card .login-brand .abyss-logo-svg{width:58px!important;height:58px!important;flex-basis:58px!important}
.login-layout>.card h1{font-size:clamp(27px,4vw,35px)!important;text-align:center!important;margin-top:10px!important}
.login-layout>.card>p{text-align:center!important}
.login-layout>.card label{margin-top:17px!important}
.login-layout>.card input{min-height:47px!important}
.login-layout>.card button{min-height:48px!important;background:linear-gradient(145deg,#d3d4d8,#9699a1)!important;color:#0a0a0b!important;border:1px solid rgba(255,255,255,.22)!important;box-shadow:0 10px 28px rgba(180,182,189,.08)!important}
.workspace{display:grid!important;grid-template-columns:repeat(12,minmax(0,1fr))!important;gap:15px!important;align-content:start!important}
.workspace>.top{grid-column:1/-1!important;width:100%!important;min-width:0!important;margin:0!important}
.workspace>section{min-width:0!important;margin:0!important;grid-column:1/-1}
.workspace>#overviewStats{grid-column:1/-1!important;display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:13px!important;margin:0!important}
.workspace>#overviewStats>.card{min-width:0!important;margin:0!important;padding:19px!important}
.workspace>#dashboardUsageCard{grid-column:span 8!important;min-width:0!important}
.workspace>#panelHealthCard{grid-column:span 4!important;min-width:0!important;display:flex;align-items:flex-start}
.workspace>#dashboardUsageCard .stats{grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:10px!important}
.workspace>#dashboardUsageCard .stats>.card{min-width:0!important;margin:0!important;padding:13px!important}
.workspace>#usageSparkline{display:block;width:100%;max-width:100%;height:144px;margin-top:10px}.chart-legend{display:flex;gap:15px;flex-wrap:wrap;margin-top:8px;color:var(--ab-muted);font-size:11px}.chart-legend span{display:inline-flex;align-items:center;gap:6px}.chart-legend i{display:inline-block;width:8px;height:8px;border-radius:50%}.chart-legend .cpu{background:var(--chart-cpu,#c8cad0)}.chart-legend .ram{background:var(--chart-ram,#8e85b8)}.chart-legend .net{background:var(--chart-net,#a2b0ba)}
.workspace .section-title{line-height:1.6}
.workspace #panelHealthCard #status{line-height:2!important;overflow-wrap:anywhere}
@media(max-width:980px){
 .workspace>#overviewStats{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 .workspace>#dashboardUsageCard,.workspace>#panelHealthCard{grid-column:1/-1!important}
}
@media(max-width:700px){
 .login-layout{min-height:100svh!important;padding:76px 12px 22px!important}
 .login-layout>.card{width:min(440px,100%)!important;padding:23px 19px!important;border-radius:21px!important}
 .login-visual .visual-orbit{top:5%!important;left:-18%!important;width:84vw!important;opacity:.16!important}
 .workspace{grid-template-columns:minmax(0,1fr)!important;gap:11px!important;padding:72px 11px 26px!important}
 .workspace>.top,.workspace>section,.workspace>#overviewStats,.workspace>#dashboardUsageCard,.workspace>#panelHealthCard{grid-column:1/-1!important}
 .workspace>#overviewStats{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:9px!important}
 .workspace>#overviewStats>.card{padding:13px!important;min-height:88px}
 .workspace>#dashboardUsageCard .stats{grid-template-columns:repeat(3,minmax(0,1fr))!important}
 .workspace>#dashboardUsageCard .stats>.card{padding:10px 8px!important}
 .workspace #dashboardUsageCard .num{font-size:clamp(18px,5vw,24px)}
 .workspace .top{display:flex;align-items:flex-start;flex-direction:column!important;gap:10px!important}
 .workspace .top .tools{width:100%;display:flex;gap:7px!important;flex-wrap:wrap!important}
 .workspace .top .tools button{flex:1 1 auto!important;width:auto!important}
}
@media(max-width:380px){
 .workspace>#overviewStats{grid-template-columns:minmax(0,1fr)!important}
 .workspace>#dashboardUsageCard .stats{grid-template-columns:repeat(3,minmax(0,1fr))!important}
 .login-layout>.card{padding:21px 16px!important}
}
@media(hover:none),(pointer:coarse){
 .login-layout>.card{backdrop-filter:none!important;-webkit-backdrop-filter:none!important}
 .workspace .card:hover,.workspace button:hover{transform:none!important}
}
/* Low-contrast marble atmosphere: soft smoke veins, never a blue/navy wash. */
/* Angel stays genuinely light: warm ivory, aged gold, and the same restrained composition. */
html[data-abyss-theme="angel"],html[data-abyss-theme="paper"]{--chart-cpu:#9c8859;--chart-ram:#9e9ab1;--chart-net:#718675}
html[data-abyss-theme="angel"] body,html[data-abyss-theme="paper"] body{background-color:#f1eee6!important;background-image:linear-gradient(145deg,#f6f4ee,#e7e1d4 58%,#f4f1e9)!important;color:#332e25!important}
html[data-abyss-theme="angel"] body:before,html[data-abyss-theme="paper"] body:before{opacity:.3!important;background-image:linear-gradient(118deg,transparent 0 16%,rgba(156,132,82,.055) 16.08%,transparent 16.24% 43%,rgba(145,124,79,.035) 43.08%,transparent 43.24% 72%,rgba(160,138,91,.045) 72.08%,transparent 72.22%),linear-gradient(164deg,transparent 0 28%,rgba(160,139,94,.03) 28.08%,transparent 28.22% 61%,rgba(160,139,94,.025) 61.08%,transparent 61.25%)}
html[data-abyss-theme="angel"] body:after,html[data-abyss-theme="paper"] body:after{opacity:.055!important;mix-blend-mode:multiply;background-image:radial-gradient(ellipse at 14% 23%,rgba(157,126,62,.11),transparent 30%),radial-gradient(ellipse at 78% 60%,rgba(171,148,102,.075),transparent 35%),repeating-linear-gradient(137deg,transparent 0 96px,rgba(126,102,55,.02) 97px,transparent 100px 181px)}
html[data-abyss-theme="angel"] .login-visual:before,html[data-abyss-theme="paper"] .login-visual:before{background:radial-gradient(ellipse at 14% 30%,rgba(165,137,79,.105),transparent 34%),radial-gradient(ellipse at 83% 63%,rgba(154,130,82,.075),transparent 32%),linear-gradient(127deg,transparent 0 21%,rgba(180,157,104,.075) 21.1%,transparent 21.45% 48%,rgba(151,130,81,.045) 48.1%,transparent 48.45% 72%,rgba(180,157,104,.045) 72.1%,transparent 72.35%)!important}
html[data-abyss-theme="angel"] .login-visual .visual-orbit,html[data-abyss-theme="paper"] .login-visual .visual-orbit{border-color:rgba(160,131,67,.2)!important;box-shadow:0 0 90px rgba(160,131,67,.045),inset 0 0 70px rgba(160,131,67,.025)!important}
html[data-abyss-theme="angel"] .login-layout>.card,html[data-abyss-theme="paper"] .login-layout>.card{background:linear-gradient(155deg,rgba(255,254,250,.97),rgba(243,239,229,.97))!important;border-color:rgba(166,140,78,.29)!important;color:#302b22!important;box-shadow:0 28px 85px rgba(82,67,37,.13),inset 0 1px rgba(255,255,255,.8)!important}
html[data-abyss-theme="angel"] .login-layout>.card h1,html[data-abyss-theme="paper"] .login-layout>.card h1{color:#312b21!important}
html[data-abyss-theme="angel"] .login-layout>.card .small,html[data-abyss-theme="paper"] .login-layout>.card .small,html[data-abyss-theme="angel"] .login-layout>.card label,html[data-abyss-theme="paper"] .login-layout>.card label{color:#766b54!important}
html[data-abyss-theme="angel"] .login-layout>.card input,html[data-abyss-theme="paper"] .login-layout>.card input{background:rgba(255,255,255,.72)!important;color:#302b22!important;border-color:rgba(155,132,80,.27)!important}
html[data-abyss-theme="angel"] .login-layout>.card button,html[data-abyss-theme="paper"] .login-layout>.card button{background:linear-gradient(145deg,#c5ad73,#a58b4e)!important;color:#17130b!important;border-color:rgba(125,100,48,.25)!important;box-shadow:0 8px 24px rgba(149,121,57,.11)!important}
html[data-abyss-theme="angel"] .workspace .card,html[data-abyss-theme="paper"] .workspace .card,html[data-abyss-theme="angel"] .workspace .panel,html[data-abyss-theme="paper"] .workspace .panel,html[data-abyss-theme="angel"] .workspace .box,html[data-abyss-theme="paper"] .workspace .box{background:linear-gradient(145deg,rgba(255,254,250,.97),rgba(241,237,227,.96))!important;border-color:rgba(164,140,83,.22)!important;color:#332e25!important;box-shadow:0 10px 28px rgba(75,63,37,.075),inset 0 1px rgba(255,255,255,.9)!important}
html[data-abyss-theme="angel"] .workspace .small,html[data-abyss-theme="paper"] .workspace .small{color:#756b58!important}
html[data-abyss-theme="angel"] .workspace input,html[data-abyss-theme="paper"] .workspace input,html[data-abyss-theme="angel"] .workspace select,html[data-abyss-theme="paper"] .workspace select,html[data-abyss-theme="angel"] .workspace textarea,html[data-abyss-theme="paper"] .workspace textarea{background:rgba(255,255,255,.83)!important;color:#302b22!important;border-color:rgba(160,137,84,.3)!important}
html[data-abyss-theme="angel"] .sidebar,html[data-abyss-theme="paper"] .sidebar{background:rgba(246,243,234,.985)!important;border-right:1px solid rgba(164,140,83,.23)!important;color:#332e25!important;box-shadow:18px 0 60px rgba(67,54,29,.12)!important}
html[data-abyss-theme="angel"] .nav-item,html[data-abyss-theme="paper"] .nav-item{color:#4b4538!important}
html[data-abyss-theme="angel"] .nav-item.active,html[data-abyss-theme="paper"] .nav-item.active{background:rgba(175,147,83,.13)!important;border-color:rgba(164,140,83,.25)!important;box-shadow:inset 3px 0 #a38a50!important}
html[data-abyss-theme="angel"] #menuToggle,html[data-abyss-theme="paper"] #menuToggle{background:rgba(250,248,241,.96)!important;color:#3b3529!important;border-color:rgba(164,140,83,.3)!important}

body{display:block!important;place-items:initial!important;padding:0!important}

body:after{opacity:.105!important;mix-blend-mode:screen;background-image:radial-gradient(ellipse at 13% 21%,rgba(195,197,204,.075),transparent 27%),radial-gradient(ellipse at 78% 18%,rgba(145,148,155,.055),transparent 24%),radial-gradient(ellipse at 63% 77%,rgba(168,170,177,.05),transparent 31%),radial-gradient(ellipse at 26% 83%,rgba(130,132,139,.038),transparent 25%),repeating-linear-gradient(137deg,transparent 0 96px,rgba(214,216,221,.015) 97px,transparent 100px 181px);background-size:100% 100%}
.login-visual:before{content:""!important;position:absolute!important;inset:-8%!important;z-index:0!important;pointer-events:none!important;opacity:.88!important;background:radial-gradient(ellipse at 14% 30%,rgba(186,189,196,.09),transparent 34%),radial-gradient(ellipse at 83% 63%,rgba(126,128,136,.065),transparent 32%),radial-gradient(ellipse at 52% 46%,rgba(130,132,139,.035),transparent 42%),linear-gradient(127deg,transparent 0 21%,rgba(220,222,227,.055) 21.1%,transparent 21.45% 48%,rgba(190,192,199,.035) 48.1%,transparent 48.45% 72%,rgba(225,226,230,.035) 72.1%,transparent 72.35%),linear-gradient(163deg,transparent 0 37%,rgba(200,202,208,.035) 37.1%,transparent 37.4% 69%,rgba(170,172,180,.035) 69.1%,transparent 69.4%);background-size:100% 100%;animation:abyssStreakDrift 34s ease-in-out infinite alternate!important}
.login-visual .visual-orbit{z-index:1!important}
@media(prefers-reduced-motion:reduce){body:before{animation:none!important}#abyssParticleCanvas{display:none!important}*,*:before,*:after{transition:none!important;animation:none!important}}

/* Reference-led finishing pass: split desktop login, eclipse/ray mark, and compact reusable page grids. */
.login-layout{display:grid!important;grid-template-columns:minmax(0,1fr) minmax(350px,.96fr)!important;place-items:stretch!important;align-content:stretch!important;width:min(1380px,100%)!important;max-width:none!important;min-height:100svh!important;margin:0 auto!important;padding:clamp(22px,4vw,58px)!important;gap:clamp(24px,4.2vw,72px)!important;direction:ltr!important}
.login-visual{position:relative!important;inset:auto!important;z-index:1!important;display:flex!important;pointer-events:auto!important;flex-direction:column!important;justify-content:center!important;align-items:center!important;text-align:center!important;min-width:0!important;padding:24px!important;border:0!important;border-radius:0!important;background:transparent!important;box-shadow:none!important;overflow:visible!important;direction:ltr!important}
.login-visual:before{content:""!important;position:absolute!important;inset:-8%!important;z-index:-1!important;pointer-events:none!important;opacity:.9!important;background:radial-gradient(ellipse at 48% 45%,rgba(188,190,197,.09),transparent 33%),radial-gradient(ellipse at 15% 20%,rgba(130,132,140,.035),transparent 35%),linear-gradient(133deg,transparent 0 35%,rgba(205,207,214,.035) 35.1%,transparent 35.35% 65%,rgba(205,207,214,.025) 65.1%,transparent 65.35%)!important}
.login-visual .visual-eyebrow,.login-visual h2,.login-visual p{display:block!important}
.login-visual .visual-eyebrow{direction:ltr!important;font-size:11px!important;letter-spacing:.24em!important;color:var(--ab-muted)!important}
.login-visual h2{margin:24px 0 5px!important;font-size:clamp(28px,3vw,42px)!important;line-height:1.45!important;letter-spacing:.12em!important;color:var(--ab-text)!important;direction:ltr!important}
.login-visual p{max-width:100%!important;margin:5px 0 0!important;color:var(--ab-muted)!important;font-size:11px!important;letter-spacing:.14em!important;line-height:1.8!important;direction:ltr!important}
.login-visual .visual-orbit{position:relative!important;top:auto!important;left:auto!important;width:min(340px,78%)!important;max-width:340px!important;aspect-ratio:1!important;align-self:center!important;margin:0 auto 14px!important;border:1px solid rgba(190,192,199,.14)!important;border-radius:50%!important;opacity:.98!important;background:radial-gradient(circle at center,#020202 0 11%,rgba(4,4,5,.98) 11.8% 12.8%,transparent 13.5%),repeating-conic-gradient(from 0deg,rgba(208,210,216,.38) 0deg .36deg,transparent .7deg 3deg)!important;box-shadow:0 0 80px rgba(188,190,197,.055),inset 0 0 38px rgba(188,190,197,.035)!important;mask-image:radial-gradient(circle,#000 0 65%,rgba(0,0,0,.78) 76%,transparent 100%)!important}
.login-visual .visual-orbit:before{inset:12%!important;border:1px solid rgba(199,201,207,.17)!important;box-shadow:0 0 34px rgba(185,187,195,.04)!important;background:transparent!important}
.login-visual .visual-orbit:after{inset:39%!important;border:1px solid rgba(215,216,222,.2)!important;background:#020202!important;box-shadow:0 0 25px rgba(0,0,0,.9)!important;transform:none!important}
.login-layout>.card{position:relative!important;z-index:2!important;align-self:center!important;justify-self:center!important;width:min(460px,100%)!important;max-width:460px!important;margin:0!important;direction:rtl!important}
.login-layout>.card .login-brand{justify-content:center!important}
@media(max-width:900px){.login-layout{grid-template-columns:minmax(0,1fr) minmax(300px,.95fr)!important;gap:18px!important;padding:22px!important}.login-visual{padding:10px!important}.login-visual .visual-orbit{width:min(280px,82%)!important}}
@media(max-width:700px){.login-layout{display:grid!important;grid-template-columns:minmax(0,1fr)!important;width:100%!important;min-height:100svh!important;padding:76px 12px 22px!important;gap:0!important}.login-visual{display:none!important}.login-layout>.card{width:min(440px,100%)!important;max-width:440px!important;padding:23px 19px!important;border-radius:21px!important}}
@media(prefers-reduced-motion:reduce){.login-visual .visual-orbit{animation:none!important}}
/* Dashboard detail pages share the same black glass, restrained silver highlight, and responsive grid. */
.workspace .reference-page-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:16px}
.workspace .reference-page-head .small{max-width:780px;line-height:1.9}
.workspace .reference-page-head button{width:auto;min-width:120px}
.server-identity{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:14px 0;padding:17px 19px;border:1px solid var(--ab-line);border-radius:16px;background:var(--ab-glass)}
.server-identity strong{font-size:clamp(17px,2vw,23px);letter-spacing:.015em;overflow-wrap:anywhere}
.server-grid,.protocol-catalog,.report-profiles{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.server-state,.protocol-state,.report-state{min-width:0;padding:16px;border:1px solid var(--ab-line);border-radius:15px;background:var(--ab-panel);box-shadow:0 12px 30px rgba(0,0,0,.12)}
.server-state .state-title,.protocol-state .state-title,.report-state .state-title{display:flex;justify-content:space-between;align-items:center;gap:10px;font-size:13px;font-weight:750}
.server-state strong,.protocol-state strong,.report-state strong{display:block;margin:11px 0 6px;font-size:18px;overflow-wrap:anywhere}
.state-chip{display:inline-flex;align-items:center;gap:6px;padding:4px 8px;border:1px solid var(--ab-line);border-radius:999px;font-size:10px;white-space:nowrap}
.state-chip:before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;box-shadow:0 0 10px currentColor}
.state-chip.good{color:#73cba0}.state-chip.bad{color:#e48e8e}.state-chip.neutral{color:var(--ab-muted)}
.protocol-state{display:grid;align-content:start;gap:7px}
.protocol-state .protocol-meta{display:flex;flex-wrap:wrap;gap:6px}
.protocol-state .protocol-meta span{display:inline-block;padding:5px 8px;border:1px solid var(--ab-line);border-radius:8px;color:var(--ab-muted);font-size:10px;overflow-wrap:anywhere}
.protocol-state .protocol-switch{display:flex;align-items:center;justify-content:space-between;gap:10px;padding-top:10px;border-top:1px solid var(--ab-line);font-size:12px}
.protocol-state .protocol-switch input{width:18px;min-height:18px;accent-color:var(--ab-accent);cursor:pointer}
.protocol-state .experimental-label{color:#d7b87a;font-size:10px}
.report-summary{padding:15px;border:1px solid var(--ab-line);border-radius:15px;background:var(--ab-glass);line-height:1.9;margin-bottom:14px}
.report-issues{display:grid;gap:8px;margin:10px 0 18px}
.report-issue{padding:11px 13px;border:1px solid var(--ab-line);border-radius:11px;background:var(--ab-panel);line-height:1.75;overflow-wrap:anywhere}
.report-issue.good{border-color:rgba(115,203,160,.24)}.report-issue.bad{border-color:rgba(228,142,142,.34)}
.report-events{display:grid;gap:8px;margin-top:10px}
.report-event{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:7px 14px;padding:11px 12px;border:1px solid var(--ab-line);border-radius:11px;background:var(--ab-panel);min-width:0}
.report-event .event-message{overflow-wrap:anywhere}.report-event .event-meta{font-size:10px;color:var(--ab-muted);white-space:nowrap}
@media(max-width:980px){.server-grid,.protocol-catalog,.report-profiles{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:700px){.server-grid,.protocol-catalog,.report-profiles{grid-template-columns:minmax(0,1fr)}.server-state,.protocol-state,.report-state{padding:14px}.report-event{grid-template-columns:minmax(0,1fr)}.report-event .event-meta{white-space:normal}.server-identity{align-items:flex-start;flex-direction:column}}
html[data-abyss-theme="angel"] .server-state,html[data-abyss-theme="angel"] .protocol-state,html[data-abyss-theme="angel"] .report-state,html[data-abyss-theme="angel"] .report-issue,html[data-abyss-theme="angel"] .report-event{background:rgba(255,254,250,.91);box-shadow:0 10px 28px rgba(74,60,33,.05)}

.login-input-wrap{position:relative!important;display:flex!important;align-items:center!important;min-width:0!important;margin:0!important}
.login-input-wrap input{width:100%!important;padding-left:48px!important;padding-right:13px!important}
.login-input-icon{position:absolute!important;z-index:2!important;left:15px!important;top:50%!important;transform:translateY(-50%)!important;color:var(--ab-muted)!important;pointer-events:none!important;font-size:15px!important;line-height:1!important}
.login-password-toggle{position:absolute!important;z-index:3!important;left:5px!important;top:50%!important;transform:translateY(-50%)!important;width:36px!important;min-width:36px!important;height:36px!important;min-height:36px!important;margin:0!important;padding:0!important;border:1px solid transparent!important;border-radius:9px!important;background:transparent!important;color:var(--ab-muted)!important;box-shadow:none!important;font-size:15px!important;line-height:1!important}
.login-password-toggle:hover{transform:translateY(-50%)!important;background:var(--ab-glass)!important;filter:none!important}

.users-search-actions{display:flex;align-items:center;gap:8px;min-width:min(100%,300px);flex-wrap:wrap}
.users-search-actions input{flex:1 1 170px;min-width:0}
.users-search-actions button{flex:0 0 auto;width:auto;min-height:40px;margin:0}
.dashboard-component-list{display:grid;gap:8px;margin-top:13px}
.dashboard-component{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 10px;border:1px solid var(--ab-line);border-radius:10px;background:var(--ab-glass);font-size:12px}
.dashboard-component .component-state{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.dashboard-component .component-state:before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor;box-shadow:0 0 8px currentColor}
.dashboard-component .component-state.good{color:#73cba0}
.dashboard-component .component-state.bad{color:#e48e8e}
.server-table-wrap{width:100%;max-width:100%;overflow-x:auto;border:1px solid var(--ab-line);border-radius:14px;margin:12px 0 18px}
.workspace table.server-table{display:table!important;width:100%;min-width:560px;border-collapse:collapse;overflow:visible;background:transparent!important}
.server-table th,.server-table td{padding:13px 12px;text-align:right;white-space:nowrap;border-bottom:1px solid var(--ab-line);font-size:12px}
.server-table th{font-weight:650;color:var(--ab-muted);background:var(--ab-glass)}
.server-table tbody tr:last-child td{border-bottom:0}
.server-table td button{margin:0;padding:7px 10px;min-height:34px;width:auto;white-space:nowrap}
html[data-abyss-theme="angel"] .dashboard-component,html[data-abyss-theme="angel"] .server-table th{background:rgba(255,254,250,.85)}
@media(max-width:700px){.users-search-actions{width:100%;min-width:0}.users-search-actions button{flex:1 1 100%}.dashboard-component{font-size:11px}.server-table th,.server-table td{padding:11px 9px}}

.top .tools{align-items:center!important;gap:8px!important}
.top-tools-search{width:clamp(145px,18vw,230px)!important;min-width:130px!important;height:39px!important;min-height:39px!important;margin:0!important;padding:9px 12px!important;border:1px solid var(--ab-line)!important;border-radius:12px!important;background:var(--ab-glass)!important;color:var(--ab-text)!important;font-size:12px!important}
.toolbar-icon{display:inline-grid!important;place-items:center!important;flex:0 0 38px!important;width:38px!important;min-width:38px!important;height:38px!important;min-height:38px!important;margin:0!important;padding:0!important;border:1px solid var(--ab-line)!important;border-radius:12px!important;background:var(--ab-glass)!important;color:var(--ab-text)!important;font-size:15px!important}
.toolbar-icon svg{width:17px;height:17px;display:block}
.account-badge{display:inline-flex;align-items:center;gap:8px;min-width:0;padding:5px 8px;border:1px solid var(--ab-line);border-radius:12px;background:var(--ab-glass);color:var(--ab-text)}
.account-avatar{display:grid;place-items:center;flex:0 0 30px;width:30px;height:30px;border:1px solid var(--ab-line);border-radius:50%;color:var(--ab-accent);font-size:16px}
.account-copy{display:grid;gap:2px;min-width:0}.account-copy b{max-width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11px}.account-copy small{font-size:9px;white-space:nowrap}
#panelHelpDialog{width:min(560px,calc(100vw - 24px));max-width:560px;padding:20px;border:1px solid var(--ab-line);border-radius:20px;background:var(--ab-bg);color:var(--ab-text)}
.help-dialog-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:14px}
.help-dialog-grid article{padding:13px;border:1px solid var(--ab-line);border-radius:13px;background:var(--ab-glass)}
.help-dialog-grid article b{font-size:12px;color:var(--ab-accent)}.help-dialog-grid article p{margin:7px 0 0;line-height:1.8}
html[data-abyss-theme="angel"] .top-tools-search,html[data-abyss-theme="angel"] .toolbar-icon,html[data-abyss-theme="angel"] .account-badge,html[data-abyss-theme="angel"] .help-dialog-grid article{background:rgba(255,254,250,.82)!important}
@media(max-width:700px){.top .tools{display:flex!important;align-items:center;gap:7px!important}.top-tools-search{width:100%!important;min-width:0!important;flex:1 1 100%!important;order:-1}.account-badge{flex:1 1 auto;justify-content:center}.account-copy b{max-width:90px}.help-dialog-grid{grid-template-columns:minmax(0,1fr)}}

.login-layout>.card form>label[for="username"],.login-layout>.card form>label[for="password"]{position:absolute!important;width:1px!important;height:1px!important;padding:0!important;margin:-1px!important;overflow:hidden!important;clip:rect(0,0,0,0)!important;white-space:nowrap!important;border:0!important}
.login-layout>.card .login-input-wrap{margin-top:12px!important}
.login-layout>.card .login-input-wrap input::placeholder{color:var(--ab-muted)!important;opacity:.95}
.login-extra-row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-top:13px;font-size:11px}
.login-extra-row .remember-option{display:flex!important;align-items:center;gap:8px;margin:0!important;color:var(--ab-muted);cursor:pointer}
.login-extra-row .remember-option input{width:15px!important;min-width:15px!important;height:15px!important;min-height:15px!important;margin:0!important;padding:0!important;accent-color:var(--ab-accent);cursor:pointer}
.login-extra-row a{color:var(--ab-muted);text-decoration:none;border-bottom:1px solid var(--ab-line);padding-bottom:2px}
.login-extra-row a:hover{color:var(--ab-text);border-color:var(--ab-accent)}
#loginHelpDialog{width:min(440px,calc(100vw - 24px));max-width:440px;padding:20px;border:1px solid var(--ab-line);border-radius:20px;background:var(--ab-bg);color:var(--ab-text)}

/* Reference login eclipse: a dark solar disc with fine monochrome corona rays. */
.login-visual{background-color:#030303!important;background-image:radial-gradient(ellipse at 50% 50%,rgba(230,231,234,.045),transparent 48%),radial-gradient(1px 1px at 12% 16%,rgba(235,236,239,.8) 98%,transparent),radial-gradient(1px 1px at 81% 23%,rgba(235,236,239,.65) 98%,transparent),radial-gradient(1px 1px at 74% 82%,rgba(235,236,239,.55) 98%,transparent),radial-gradient(1px 1px at 26% 77%,rgba(235,236,239,.5) 98%,transparent),linear-gradient(145deg,#050505,#010101 68%,#070707)!important;background-size:100% 100%,310px 260px,370px 300px,290px 330px,410px 350px,100% 100%!important}
.login-visual .visual-orbit{border:0!important;box-shadow:none!important;background:repeating-conic-gradient(from -4deg at 50% 50%,rgba(214,216,221,.26) 0deg .22deg,transparent .24deg 3.4deg);filter:drop-shadow(0 0 18px rgba(220,222,226,.07));}
.login-visual .visual-orbit:before{inset:0!important;border:0!important;border-radius:50%!important;transform:none!important;background:radial-gradient(circle at 50% 50%,#000 0 15.5%,rgba(0,0,0,.97) 16% 18%,transparent 18.7%);box-shadow:inset 0 0 32px rgba(0,0,0,.95),0 0 0 1px rgba(235,236,239,.08);}
.login-visual .visual-orbit:after{inset:13%!important;border:1px solid rgba(220,222,226,.14)!important;border-radius:50%!important;transform:none!important;box-shadow:0 0 26px rgba(225,226,230,.08),inset 0 0 22px rgba(220,222,226,.035)!important;background:transparent!important;}
.login-visual .visual-eyebrow{letter-spacing:.25em}
@media(max-width:700px){.login-visual{display:none!important}}

/* Desktop reference layout: persistent left rail; drawer only on mobile. */
@media(min-width:851px){
 #menuToggle{display:none!important} #abyssMenuShade{display:none!important}
 .app-shell{display:block!important;min-height:100vh!important}
 .sidebar{position:fixed!important;left:0!important;right:auto!important;top:0!important;bottom:0!important;width:248px!important;height:100dvh!important;max-height:100dvh!important;transform:translateX(0)!important;visibility:visible!important;overflow-y:auto!important;border-right:1px solid rgba(185,188,194,.18)!important;padding:22px 14px!important;z-index:100!important}
 .workspace{width:calc(100% - 248px)!important;max-width:none!important;margin:0 0 0 248px!important;padding:28px clamp(18px,2vw,34px) 42px!important;min-width:0!important}
 .workspace .top{display:flex;align-items:center;gap:18px;flex-wrap:wrap;padding-top:0!important;margin-bottom:22px}
 .workspace .top .abyss-brand-row{margin-right:auto}
 .workspace .top .section-heading{flex:1 0 100%;margin:8px 0 0}
 .workspace .top .tools{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
 .stats{grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:12px!important}
 .workspace [data-section-page],.workspace .card,.workspace .panel,.workspace .box{min-width:0}
}
@media(min-width:851px) and (max-width:1150px){
 .sidebar{width:220px!important}
 .workspace{width:calc(100% - 220px)!important;margin-left:220px!important;padding-inline:18px!important}
 .stats{grid-template-columns:repeat(2,minmax(0,1fr))!important}
}
.side-caption-top{padding-top:38px!important}
.sidebar-close{display:none;position:absolute;top:10px;right:10px;width:27px;height:27px;padding:0;border:1px solid rgba(190,192,198,.18);border-radius:50%;background:rgba(255,255,255,.035);color:var(--ab-muted);font-size:19px;line-height:1;align-items:center;justify-content:center;z-index:3;cursor:pointer}
@media(max-width:850px){.sidebar-close{display:flex}}
@media(max-width:850px){
 #menuToggle{display:inline-flex!important}
 .sidebar{transform:translateX(-105%)!important;visibility:visible!important}
 .sidebar.open{transform:translateX(0)!important}
 .workspace{width:100%!important;max-width:none!important;margin:0!important}
}
@media(prefers-reduced-motion:reduce){.sidebar,#menuToggle,#abyssMenuShade{transition:none!important}}

/* Keep the usage chart focused on traffic only; system resource metrics belong on the diagnostics page, not inside this dashboard card. */
html body main.app-shell>.workspace>#dashboardUsageCard>.stats{display:none!important}
html body main.app-shell>.workspace>#dashboardUsageCard>#usageSparkline{margin-top:12px!important}
html body main.app-shell>.workspace>#dashboardUsageCard>#chartNote{margin-top:6px!important}

/* Reference correction: restore the quiet starfield and make the rays genuinely subtle. */
body:before{opacity:.16!important;background-image:linear-gradient(118deg,transparent 0 18%,rgba(205,207,214,.025) 18.08%,transparent 18.22% 54%,rgba(185,188,194,.018) 54.08%,transparent 54.22% 79%,rgba(220,221,225,.02) 79.08%,transparent 79.2%),linear-gradient(164deg,transparent 0 32%,rgba(190,193,199,.016) 32.08%,transparent 32.22% 68%,rgba(210,212,216,.014) 68.08%,transparent 68.2%)!important;animation:abyssStreakDrift 46s ease-in-out infinite alternate!important}
body:after{content:""!important;position:fixed!important;inset:0!important;z-index:0!important;pointer-events:none!important;opacity:.46!important;mix-blend-mode:screen!important;background-image:radial-gradient(1px 1px at 4% 12%,rgba(245,246,250,.82) 55%,transparent 100%),radial-gradient(1px 1px at 11% 68%,rgba(228,230,236,.62) 55%,transparent 100%),radial-gradient(1.2px 1.2px at 18% 31%,rgba(245,246,250,.72) 55%,transparent 100%),radial-gradient(1px 1px at 25% 84%,rgba(228,230,236,.58) 55%,transparent 100%),radial-gradient(1px 1px at 31% 19%,rgba(245,246,250,.68) 55%,transparent 100%),radial-gradient(1.3px 1.3px at 39% 57%,rgba(228,230,236,.7) 55%,transparent 100%),radial-gradient(1px 1px at 46% 9%,rgba(245,246,250,.64) 55%,transparent 100%),radial-gradient(1px 1px at 53% 76%,rgba(228,230,236,.62) 55%,transparent 100%),radial-gradient(1.2px 1.2px at 61% 39%,rgba(245,246,250,.72) 55%,transparent 100%),radial-gradient(1px 1px at 68% 15%,rgba(228,230,236,.62) 55%,transparent 100%),radial-gradient(1px 1px at 74% 88%,rgba(245,246,250,.66) 55%,transparent 100%),radial-gradient(1.2px 1.2px at 82% 49%,rgba(228,230,236,.72) 55%,transparent 100%),radial-gradient(1px 1px at 89% 24%,rgba(245,246,250,.64) 55%,transparent 100%),radial-gradient(1px 1px at 96% 72%,rgba(228,230,236,.7) 55%,transparent 100%),radial-gradient(ellipse at 16% 20%,rgba(185,187,194,.025),transparent 28%),radial-gradient(ellipse at 78% 72%,rgba(160,162,170,.022),transparent 32%)!important;background-size:100% 100%!important}
.sidebar{width:190px!important}
</style>"""
ABYSS_LAYOUT_REPAIR_JS = r"""<script id="abyss-layout-repair-js">
(()=> {
  const init=()=>{
    const sidebar=document.getElementById('sidebar');
    const menu=document.getElementById('menuToggle');
    if(!sidebar || !menu) return;
    let shade=document.getElementById('abyssMenuShade');
    if(!shade){shade=document.createElement('div');shade.id='abyssMenuShade';shade.setAttribute('aria-hidden','true');const shell=document.querySelector('.app-shell');(shell||document.body).appendChild(shade);}
    const closeButton=document.createElement('button');
    closeButton.type='button';
    closeButton.className='sidebar-close';
    closeButton.setAttribute('aria-label','بستن منو');
    closeButton.textContent='×';
    const brand=sidebar.querySelector('.side-brand');
    (brand||sidebar).prepend(closeButton);
    const setOpen=(open)=>{
      if(open){
        sidebar.scrollTop=0;
        const nav=sidebar.querySelector('.side-nav');
        if(nav) nav.scrollTop=0;
      }
      sidebar.classList.toggle('open',open);
      document.body.classList.toggle('abyss-menu-open',open);
      menu.setAttribute('aria-expanded',String(open));
      menu.setAttribute('aria-label',open?'بستن منو':'باز کردن منو');
      menu.textContent='☰';
    };
    closeButton.addEventListener('click',()=>setOpen(false));
    window.toggleSidebar=()=>setOpen(!sidebar.classList.contains('open'));
    menu.removeAttribute('onclick');menu.addEventListener('click',e=>{e.preventDefault();setOpen(!sidebar.classList.contains('open'));});
    shade.addEventListener('click',()=>setOpen(false));
    sidebar.addEventListener('click',e=>{if(e.target===sidebar && !e.target.closest('button,a,input,select,textarea'))setOpen(false);});
    sidebar.querySelectorAll('[data-nav]').forEach(item=>item.addEventListener('click',()=>setOpen(false)));
    document.addEventListener('keydown',e=>{if(e.key==='Escape')setOpen(false);});
    const original=window.showSection;
    if(typeof original==='function'){
      window.showSection=(name)=>{original(name);setOpen(false);};
      original('dashboard');
    } else {
      document.querySelectorAll('[data-section-page]').forEach(el=>el.classList.toggle('nav-hidden',el.dataset.sectionPage!=='dashboard'));
    }
    menu.style.display='inline-flex';
  };
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init,{once:true});else init();
})();
</script>"""
LOGIN = LOGIN.replace('<body class="login-page"><main class="card">','<body class="login-page"><div class="login-layout"><aside class="login-visual" aria-label="Abyss Tunnel"><img class="visual-orbit" src="/brand/abyss-tunnel-logo.jpg" alt="AbyssTunnel · I.T.A."></aside><main class="card">').replace('</form></main></body>','</form></main><dialog id="loginHelpDialog"><div class="modal-top"><div><h2>بازیابی رمز عبور</h2><div class="small">راهنمای دسترسی امن</div></div><button type="button" onclick="document.getElementById(\'loginHelpDialog\').close()" aria-label="بستن">✕</button></div><p class="small">بازیابی از طریق ایمیل در این استقرار پیکربندی نشده است. اگر رمز عبور را تغییر داده‌ای و فراموش کرده‌ای، از مالک پنل برای بازنشانی امن کمک بگیر.</p></dialog></div></body>').replace('</dialog></div></body>','</dialog><footer class="login-reference-footer"><div class="login-footer-links"><a href="https://github.com/bodisbos-cmd/Void" target="_blank" rel="noopener">⌘ GitHub ↗</a><a href="#support-link-not-configured" onclick="if(this.getAttribute(&quot;href&quot;)==&quot;#support-link-not-configured&quot;){alert(&quot;لینک حمایت مالی هنوز تنظیم نشده است؛ متغیر SUPPORT_URL را در Railway تنظیم کن.&quot;);return false}">◇ حمایت از پروژه</a><a href="https://t.me/AbyssTunnel" target="_blank" rel="noopener noreferrer">✈ تلگرام ↗</a></div><div class="login-footer-brand">AbyssTunnel · I.T.A.<small>Secure · Private · Unlimited</small></div></footer></div></body>')
ABYSS_FINAL_LAYOUT_CSS = r"""<style id="abyss-final-layout">
/* Final cascade layer: deliberately last so the reference layout wins over legacy inline templates. */
.login-layout{position:relative!important;isolation:isolate!important;display:grid!important;grid-template-columns:minmax(0,1fr)!important;place-items:center!important;align-content:center!important;gap:0!important;width:100%!important;max-width:none!important;min-height:100dvh!important;margin:0!important;padding:28px 14px!important;direction:rtl!important}
.login-visual{position:fixed!important;inset:0!important;z-index:0!important;display:block!important;pointer-events:none!important;padding:0!important;border:0!important;border-radius:0!important;background:transparent!important;box-shadow:none!important;overflow:hidden!important;backdrop-filter:none!important;-webkit-backdrop-filter:none!important}
.login-visual .visual-eyebrow,.login-visual h2,.login-visual p{display:none!important}
.login-visual .visual-orbit{position:absolute!important;top:4%!important;left:4%!important;width:min(56vw,610px)!important;max-width:none!important;aspect-ratio:1!important;margin:0!important;opacity:.21!important;pointer-events:none!important}
.login-layout>.card{position:relative!important;z-index:2!important;width:min(100%,430px)!important;max-width:430px!important;margin:0 auto!important;justify-self:center!important;align-self:center!important}
.login-layout:before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;background:radial-gradient(circle at 50% 42%,rgba(205,207,213,.075),transparent 38%),radial-gradient(circle at 50% 50%,#050505 0,#020202 72%)}
[data-section-page].nav-hidden{display:none!important}
[data-section-page]:not(.nav-hidden){display:block}
#abyssMenuShade{position:fixed;inset:0;z-index:49;background:rgba(0,0,0,.62);opacity:0;pointer-events:none;transition:opacity .2s ease}
body.abyss-menu-open #abyssMenuShade{opacity:1;pointer-events:auto}
@media(max-width:850px){.login-layout{padding:20px 14px!important}.login-layout>.card{width:min(100%,420px)!important}.login-visual .visual-orbit{width:90vw!important;left:-20vw!important;top:-8%!important;opacity:.15!important}}
/* Ensure the section state wins over legacy display:grid!important rules. */
html body .workspace [data-section-page].nav-hidden,
html body .workspace .stats[data-section-page].nav-hidden,
html body .workspace section.card[data-section-page].nav-hidden{display:none!important;visibility:hidden!important;pointer-events:none!important}
html body .workspace [data-section-page]:not(.nav-hidden){visibility:visible}
html body .workspace #overviewStats[data-section-page="dashboard"]{display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important}
html body .workspace #dashboardUsageCard[data-section-page="dashboard"]{display:block!important;width:100%;max-width:100%;margin-top:16px}
html body .workspace #dashboardUsageCard>.stats{display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))!important}
html body .workspace #dashboardUsageCard>.stats>.card{min-width:0!important}
html body .workspace #dashboardUsageCard canvas{display:block;width:100%!important;max-width:100%!important}
@media(max-width:850px){
 html body .workspace #overviewStats[data-section-page="dashboard"]{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body .workspace #dashboardUsageCard>.stats{grid-template-columns:repeat(3,minmax(0,1fr))!important}
}
@media(min-width:851px) and (max-width:1150px){html body .workspace #overviewStats[data-section-page="dashboard"]{grid-template-columns:repeat(2,minmax(0,1fr))!important}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{scroll-behavior:auto!important;animation-duration:.01ms!important;transition-duration:.01ms!important}}

/* ID-specific hiding is required because legacy #id rules have higher specificity than generic section selectors. */
html body .workspace>#overviewStats.nav-hidden,
html body .workspace>#dashboardUsageCard.nav-hidden,
html body .workspace>#panelHealthCard.nav-hidden,
html body .workspace>section#clientsCard.nav-hidden,
html body .workspace>section#userManagement.nav-hidden,
html body .workspace>section#protocolsCard.nav-hidden,
html body .workspace>section#serversCard.nav-hidden,
html body .workspace>section#reportsCard.nav-hidden,
html body .workspace>section#settingsCard.nav-hidden{display:none!important}
html body .workspace>#overviewStats:not(.nav-hidden){display:grid!important}
html body .workspace>#dashboardUsageCard:not(.nav-hidden){display:block!important}
html body .workspace>#panelHealthCard:not(.nav-hidden){display:block!important}

/* High-specificity section state overrides legacy ID-based display:grid rules. */
html body .workspace>#overviewStats.nav-hidden,
html body .workspace>#dashboardUsageCard.nav-hidden,
html body .workspace>#panelHealthCard.nav-hidden,
html body .workspace>section.card.nav-hidden,
html body .workspace>section.nav-hidden{display:none!important;visibility:hidden!important;pointer-events:none!important}
html body .workspace>#overviewStats:not(.nav-hidden),
html body .workspace>#dashboardUsageCard:not(.nav-hidden),
html body .workspace>#panelHealthCard:not(.nav-hidden){visibility:visible!important}

/* Navigation visibility must outrank legacy ID selectors carrying display:grid!important. */
html body .workspace>#overviewStats.nav-hidden,
html body .workspace>#dashboardUsageCard.nav-hidden,
html body .workspace>#panelHealthCard.nav-hidden,
html body .workspace>#createServiceCard.nav-hidden,
html body .workspace>section[id].nav-hidden{display:none!important;visibility:hidden!important;pointer-events:none!important}
html body .workspace>#overviewStats:not(.nav-hidden){display:grid!important}
html body .workspace>#dashboardUsageCard:not(.nav-hidden){display:block!important}

/* Reference fidelity pass: denser raised dashboard cards and restrained monochrome atmosphere. */
@media(min-width:851px){
 .workspace .stats{gap:10px!important}
 .workspace .stats>.card{padding:14px 16px!important;border-radius:14px!important;min-height:82px!important}
 .workspace .stats .num{font-size:25px!important;line-height:1.25!important}
 .workspace .section-heading{font-size:20px!important}
 .workspace .card,.workspace .panel,.workspace .box{box-shadow:0 8px 24px rgba(0,0,0,.22),inset 0 1px rgba(255,255,255,.035)!important}
}
@media(min-width:851px) and (max-height:900px){
 .workspace{padding-top:68px!important}
 .workspace .stats>.card{min-height:72px!important}
}
body:before{opacity:.19!important}

/* Reference match pass: restore the two-column eclipse login composition from the supplied screenshots. */
@media(min-width:851px){
 .login-layout{direction:ltr!important;grid-template-columns:minmax(0,1fr) minmax(0,1fr)!important;grid-template-rows:minmax(0,1fr)!important;place-items:center!important;align-content:stretch!important;gap:clamp(24px,4vw,72px)!important;padding:5vh clamp(26px,5vw,86px)!important;min-height:100vh!important}
 .login-layout>.login-visual{position:relative!important;inset:auto!important;grid-column:1!important;grid-row:1!important;width:100%!important;height:100%!important;min-height:620px!important;display:flex!important;flex-direction:column!important;align-items:center!important;justify-content:center!important;overflow:visible!important;pointer-events:none!important}
 .login-layout>.login-visual .visual-orbit{position:absolute!important;top:50%!important;left:50%!important;transform:translate(-50%,-50%)!important;width:min(43vw,610px)!important;opacity:.75!important}
 .login-layout>.card{grid-column:2!important;grid-row:1!important;justify-self:center!important;align-self:center!important;width:min(100%,430px)!important}
 .login-layout:before{background:radial-gradient(ellipse at 24% 50%,rgba(160,163,171,.04),transparent 34%),#020202!important}
}
@media(max-width:850px){
 .login-layout{direction:rtl!important;grid-template-columns:minmax(0,1fr)!important}
 .login-layout>.login-visual{position:fixed!important;inset:0!important;min-height:0!important}
 .login-layout>.login-visual .visual-orbit{top:8%!important;left:50%!important;transform:translateX(-50%)!important;width:82vw!important;opacity:.28!important}
 .login-layout>.card{grid-column:1!important;grid-row:1!important}
}
/* Dashboard components follow the compact reference dashboard proportions. */
@media(min-width:1151px){
 .workspace>#dashboardUsageCard{grid-column:span 7!important}
 .workspace>#panelHealthCard{grid-column:span 5!important}
}
.workspace>#panelHealthCard{padding:18px!important}
.workspace>#panelHealthCard #status{gap:7px!important}
.workspace>#panelHealthCard #status>*{padding:9px 11px!important;border-radius:11px!important}
.sidebar{width:218px!important}
.workspace{max-width:calc(100% - 218px)!important}
@media(max-width:850px){
 .sidebar{width:min(290px,84vw)!important}
 .workspace{max-width:100%!important}
}


/* Explicit ID-level section hiding: legacy ID selectors with !important otherwise keep hidden sections in the grid. */
html body .workspace>#overviewStats.nav-hidden,
html body .workspace>#dashboardUsageCard.nav-hidden,
html body .workspace>#panelHealthCard.nav-hidden,
html body .workspace>#createServiceCard.nav-hidden{display:none!important;visibility:hidden!important;pointer-events:none!important}
html body .workspace>#overviewStats:not(.nav-hidden){display:grid!important}
html body .workspace>#dashboardUsageCard:not(.nav-hidden),
html body .workspace>#panelHealthCard:not(.nav-hidden),
html body .workspace>#createServiceCard:not(.nav-hidden){display:block!important}
html body .workspace>#dashboardUsageCard:not(.nav-hidden){grid-column:span 8!important}
html body .workspace>#panelHealthCard:not(.nav-hidden){grid-column:span 4!important}
@media(max-width:980px){
 html body .workspace>#dashboardUsageCard:not(.nav-hidden),
 html body .workspace>#panelHealthCard:not(.nav-hidden){grid-column:1/-1!important}
}
/* Hide ID-targeted dashboard sections even against legacy ID selectors using display:grid!important. */
html body .workspace>#overviewStats.nav-hidden,
html body .workspace>#dashboardUsageCard.nav-hidden,
html body .workspace>#panelHealthCard.nav-hidden{display:none!important;visibility:hidden!important;pointer-events:none!important}
html body .workspace>#overviewStats:not(.nav-hidden){display:grid!important}
html body .workspace>#dashboardUsageCard:not(.nav-hidden),
html body .workspace>#panelHealthCard:not(.nav-hidden){display:block!important}
/* Critical section visibility fix: ID-level dashboard display rules must not override navigation state. */
html body .workspace #overviewStats.nav-hidden,
html body .workspace #dashboardUsageCard.nav-hidden,
html body .workspace #panelHealthCard.nav-hidden{display:none!important;visibility:hidden!important;pointer-events:none!important}
html body .workspace #overviewStats:not(.nav-hidden){display:grid!important}
html body .workspace #dashboardUsageCard:not(.nav-hidden),
html body .workspace #panelHealthCard:not(.nav-hidden){display:block!important}

/* ID selectors from the legacy dashboard had higher specificity than the generic hidden-state rule. */
html body .workspace>#overviewStats.nav-hidden,
html body .workspace>#dashboardUsageCard.nav-hidden,
html body .workspace>#panelHealthCard.nav-hidden,
html body .workspace>#createServiceCard.nav-hidden,
html body .workspace>section.card.nav-hidden{display:none!important;visibility:hidden!important;pointer-events:none!important}
html body .workspace>#overviewStats:not(.nav-hidden){display:grid!important}
html body .workspace>#dashboardUsageCard:not(.nav-hidden),
html body .workspace>#panelHealthCard:not(.nav-hidden){display:block!important}
/* Final screenshot-driven repairs: keep the dashboard health panel readable and prevent mobile overflow. */
/* Keep the theme selector inside the dashboard toolbar; it is not part of the login composition. */
body:has(.login-layout) #abyssThemeDock{display:none!important}
body:has(.login-layout) .login-layout>.card{border-top:1px solid rgba(205,208,214,.2)!important}
body:has(.login-layout) .login-layout>.card:before{background:linear-gradient(90deg,transparent,rgba(200,202,207,.18),transparent)!important}
.workspace>#dashboardUsageCard>.section-title{color:#d4d5d8!important}
.workspace>#panelHealthCard>.section-title{color:#e4e5e7!important}

:root{--ab-mint:#a9b9b0!important;--abyss-mint:#a9b9b0!important}
html,body{max-width:100%;overflow-x:clip!important}
input[type=checkbox],input[type=radio],.profile-option input{accent-color:#a9b9b0!important}
.login-layout>.card{border-top-color:rgba(205,208,214,.22)!important}
.login-layout>.card button{background:linear-gradient(145deg,#c8c9cc,#96989e)!important;color:#09090a!important}
.workspace>#dashboardUsageCard{grid-column:1/-1!important;width:100%!important}
.workspace>#panelHealthCard{grid-column:1/-1!important;width:100%!important;display:block!important;min-width:0!important;overflow:hidden!important}
.workspace>#panelHealthCard #status{display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:10px!important;width:100%!important;min-width:0!important}
.workspace>#panelHealthCard #status>*{min-width:0!important;max-width:100%!important;overflow-wrap:anywhere!important;white-space:normal!important}
.workspace>#panelHealthCard .section-title,.workspace>#panelHealthCard .small{max-width:100%!important;overflow-wrap:anywhere!important}
.workspace>#dashboardUsageCard>.stats{margin-top:14px!important}
.workspace>#dashboardUsageCard>.stats>.card{border-radius:16px!important}
@media(max-width:850px){
 body:not(.abyss-menu-open) .sidebar{transform:translateX(-110%)!important;visibility:hidden!important;pointer-events:none!important}
 body.abyss-menu-open .sidebar{transform:translateX(0)!important;visibility:visible!important;pointer-events:auto!important}
 .workspace{width:100%!important;max-width:100%!important;min-width:0!important;margin:0!important;overflow-x:clip!important}
 .workspace .top,.workspace .top>*{max-width:100%!important;min-width:0!important}
 .workspace .abyss-brand-row{max-width:100%!important;overflow:hidden!important}
 .workspace .brand-name{min-width:0!important;max-width:100%!important}
 .workspace .top .tools{min-width:0!important}
 .workspace .top .tools>*{min-width:0!important;max-width:100%!important}
 .workspace>#panelHealthCard #status{grid-template-columns:repeat(2,minmax(0,1fr))!important}
}
/* Final compact section placement and neutral palette cleanup. */
.workspace{grid-auto-flow:row!important;grid-auto-rows:max-content!important;align-content:start!important}
.workspace>section[data-section-page]{align-self:start!important;min-height:0!important}
html body .workspace>#createServiceCard:not(.nav-hidden){margin-block-start:0!important;grid-column:1/-1!important}
html body .workspace>#createServiceCard .reference-page-head{margin-block-start:0!important}
.login-layout>.card{border-top:1px solid rgba(210,212,216,.19)!important;box-shadow:0 22px 70px rgba(0,0,0,.42),inset 0 1px rgba(255,255,255,.025)!important}
.login-layout>.card:before{display:none!important}
.login-layout .login-brand .abyss-logo-svg{filter:grayscale(1)!important}
@media(max-width:850px){
 .workspace>section[data-section-page]{grid-column:1/-1!important}
 html body .workspace>#createServiceCard:not(.nav-hidden){width:100%!important}
}
@media(max-width:390px){
 .workspace{padding-left:10px!important;padding-right:10px!important}
 .workspace .brand-name b{font-size:14px!important;letter-spacing:.08em!important}
 .workspace .top .tools button{flex:1 1 calc(33.333% - 7px)!important}
 .workspace>#panelHealthCard #status{grid-template-columns:repeat(2,minmax(0,1fr))!important}
}


/* Recent activity cards keep long event messages readable inside the narrower status column. */
.workspace #recentActivityList .report-event{display:grid!important;grid-template-columns:minmax(0,1fr)!important;gap:5px!important;align-items:start!important;min-width:0!important;padding:10px 12px!important}
.workspace #recentActivityList .event-message{display:block!important;min-width:0!important;max-width:100%!important;white-space:normal!important;overflow-wrap:anywhere!important;word-break:normal!important;line-height:1.55!important}
.workspace #recentActivityList .event-meta{display:block!important;min-width:0!important;max-width:100%!important;direction:ltr!important;text-align:left!important;white-space:normal!important;overflow-wrap:anywhere!important;font-size:10px!important;line-height:1.45!important;color:var(--ab-muted)!important}

/* Compact mobile toolbar: keep essential controls usable without pushing the dashboard far below the fold. */
@media(max-width:700px){
 html body .workspace .top{gap:7px!important;padding-bottom:10px!important}
 html body .workspace .top .tools{display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;grid-auto-flow:row!important;gap:5px!important;width:100%!important;align-items:stretch!important}
 html body .workspace .top .tools #globalSearch,
 html body .workspace .top .tools .top-tools-search{grid-column:1/-1!important;width:100%!important;min-height:36px!important}
 html body .workspace .top .tools button{flex:none!important;width:100%!important;min-width:0!important;min-height:34px!important;padding:6px 4px!important;font-size:11px!important;white-space:normal!important}
 html body .workspace .top .tools .account-badge{grid-column:span 2!important;min-width:0!important;max-width:100%!important;padding:4px 7px!important;justify-content:center!important}
 html body .workspace .top .tools .account-copy{min-width:0!important;max-width:100%!important;overflow-wrap:anywhere!important}
 html body .workspace .top .tools #abyssThemeDock{grid-column:span 2!important;width:100%!important;max-width:100%!important;min-width:0!important;display:flex!important;justify-content:center!important;gap:5px!important;padding:5px 7px!important}
 html body .workspace .top .tools #abyssThemeDock select{min-width:0!important;width:auto!important;max-width:calc(100% - 34px)!important;font-size:10px!important}
}

/* Visual review fix: non-dashboard sections must occupy the first available workspace row.
   Older layout rules left their actual forms/tables below a large empty dashboard-sized grid area. */
@media(min-width:851px){
 html body .workspace>[data-section-page]:not(.nav-hidden):not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard){
   grid-row:auto!important;
   grid-column:1/-1!important;
   align-self:start!important;
   min-height:0!important;
   height:auto!important;
   margin-block:0 14px!important;
 }
 html body .workspace>[data-section-page]:not(.nav-hidden):not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard)>.reference-page-head{
   margin-block-start:0!important;
 }
}
@media(max-width:850px){
 html body .workspace>[data-section-page]:not(.nav-hidden):not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard){
   grid-row:auto!important;
   grid-column:1/-1!important;
   align-self:start!important;
   min-height:0!important;
   height:auto!important;
   margin-block:0 12px!important;
 }
}

/* Screenshot-review follow-up: restore the reference dashboard's side-by-side monitoring
   and service-health cards; keep recent activity from stretching the entire page. */
@media(min-width:1151px){
 html body .workspace>#dashboardUsageCard[data-section-page="dashboard"]{
   grid-column:span 7!important;width:auto!important;min-width:0!important;margin-top:0!important;
 }
 html body .workspace>#panelHealthCard[data-section-page="dashboard"]{
   grid-column:span 5!important;width:auto!important;min-width:0!important;align-self:start!important;
 }
}
html body .workspace>#panelHealthCard #recentActivityList{
 max-height:260px!important;overflow-y:auto!important;overscroll-behavior:contain!important;
 scrollbar-width:thin!important;
}
html body .workspace>#panelHealthCard #dashboardComponentStatus{width:100%!important;min-width:0!important}
html body .workspace>#panelHealthCard .section-title{line-height:1.45!important}
@media(min-width:851px) and (max-width:1150px){
 html body .workspace>#dashboardUsageCard,html body .workspace>#panelHealthCard{
   grid-column:1/-1!important;width:100%!important;
 }
}
@media(max-width:850px){
 html body .workspace>#panelHealthCard #status{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body .workspace>#panelHealthCard #recentActivityList{max-height:220px!important}
}

/* Visual pass 3: compact reference-like dashboard and avoid oversized toolbar on narrow screens. */
@media(min-width:1151px){
 html body .workspace>#dashboardUsageCard[data-section-page="dashboard"]{
   grid-column:6 / span 7!important;
   grid-row:2!important;
 }
 html body .workspace>#panelHealthCard[data-section-page="dashboard"]{
   grid-column:1 / span 5!important;
   grid-row:2!important;
 }
 html body .workspace>#overviewStats[data-section-page="dashboard"]{
   grid-column:1/-1!important;
 }
}
html body .workspace>#dashboardUsageCard .chart-wrap,
html body .workspace>#dashboardUsageCard canvas,
html body .workspace>#dashboardUsageCard svg{max-width:100%!important}
html body .workspace>#panelHealthCard #recentActivityList{
 max-height:190px!important;overflow:auto!important;
}
@media(min-width:851px){
 html body .workspace{align-content:start!important;align-items:start!important}
 html body .workspace>[data-section-page]:not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard):not(.nav-hidden){
   min-height:0!important;
 }
}
@media(max-width:850px){
 html body .topbar,html body .header-actions,html body .toolbar-actions{
   max-width:100%!important;flex-wrap:wrap!important;gap:6px!important;
 }
 html body .workspace>#panelHealthCard #status{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body .workspace>#dashboardUsageCard,
 html body .workspace>#panelHealthCard{min-width:0!important;max-width:100%!important}
 html body .workspace>#dashboardUsageCard .chart-wrap{overflow:hidden!important}
}

/* Reference fidelity pass: establish an intentional dashboard grid rather than relying on
   auto-placement; keep the overview metrics above the chart and service health panels. */
@media(min-width:851px){
 html body .app-shell{grid-template-columns:196px minmax(0,1fr)!important;max-width:none!important}
 html body .sidebar{width:196px!important;box-sizing:border-box!important;padding:18px 10px!important}
 html body .workspace{
   display:grid!important;
   grid-template-columns:repeat(12,minmax(0,1fr))!important;
   grid-auto-flow:row!important;
   align-content:start!important;
   align-items:start!important;
   gap:12px!important;
   width:100%!important;max-width:none!important;
   min-width:0!important;
   padding:14px 18px 26px!important;
 }
 html body .workspace>.top{grid-column:1/-1!important;grid-row:1!important;min-width:0!important;display:flex!important;align-items:center!important;gap:12px!important;padding:2px 0 12px!important}
 html body .workspace>#overviewStats{grid-column:1/-1!important;grid-row:2!important;margin:0!important;display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:10px!important;min-width:0!important}
 html body .workspace>#dashboardUsageCard{grid-column:6/span 7!important;grid-row:3!important;align-self:start!important;margin:0!important;min-width:0!important}
 html body .workspace>#panelHealthCard{grid-column:1/span 5!important;grid-row:3!important;align-self:start!important;margin:0!important;min-width:0!important}
 html body .workspace>.top .abyss-brand-row{flex:0 0 auto!important}
 html body .workspace>.top .mint{margin-inline-start:auto!important;white-space:nowrap!important}
 html body .workspace>.top .section-heading{margin:0!important;font-size:18px!important;white-space:nowrap!important}
 html body .workspace>.top .tools{flex:1 1 auto!important;min-width:0!important;display:flex!important;justify-content:flex-end!important;flex-wrap:wrap!important;gap:6px!important}
 html body .workspace>.top .tools input{width:190px!important;min-width:100px!important}
 html body .workspace>#overviewStats>.card{min-width:0!important;margin:0!important;padding:15px 16px!important}
 html body .workspace>#dashboardUsageCard,html body .workspace>#panelHealthCard{padding:16px!important}
 html body .workspace>#dashboardUsageCard>.stats{display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:8px!important;margin:12px 0!important}
 html body .workspace>#dashboardUsageCard>.stats>.card{min-width:0!important;margin:0!important;padding:10px!important}
 html body .workspace>#dashboardUsageCard canvas{display:block!important;width:100%!important;height:150px!important}
 html body .workspace>#panelHealthCard #status{display:none!important}
 html body .workspace>#panelHealthCard #dashboardComponentStatus{display:grid!important;grid-template-columns:1fr!important;gap:7px!important}
 html body .workspace>#panelHealthCard .report-events{display:grid!important;gap:7px!important}
 html body .workspace>[data-section-page]:not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard):not(.nav-hidden){
   grid-column:1/-1!important;grid-row:auto!important;align-self:start!important;margin:0!important;min-width:0!important;
 }
}
html body .sidebar{background:linear-gradient(180deg,rgba(9,9,10,.98),rgba(3,3,4,.99))!important;border-right:1px solid rgba(180,182,188,.16)!important;border-left:1px solid rgba(180,182,188,.12)!important}
html body .side-brand{padding:7px 8px 18px!important}
html body .side-nav{gap:4px!important}
html body .nav-item{min-height:37px!important;padding:9px 10px!important;border-radius:10px!important;font-size:12px!important}
html body .nav-item:hover,html body .nav-item.active{background:linear-gradient(120deg,rgba(220,222,228,.13),rgba(220,222,228,.035))!important;border-color:rgba(205,207,213,.18)!important;color:#f0f0f2!important;box-shadow:inset 0 1px 0 rgba(255,255,255,.04)!important}
html body .workspace .card{background:linear-gradient(145deg,rgba(16,16,18,.97),rgba(6,6,7,.98))!important;border-color:rgba(176,179,187,.17)!important;box-shadow:0 10px 28px rgba(0,0,0,.2),inset 0 1px 0 rgba(255,255,255,.035)!important;border-radius:13px!important}
html body .workspace #overviewStats>.card .num{font-size:clamp(20px,2vw,29px)!important}
html body .workspace .section-title{font-size:14px!important;letter-spacing:0!important}
html body .workspace .small{line-height:1.5!important}
@media(min-width:851px) and (max-width:1150px){
 html body .workspace{grid-template-columns:repeat(6,minmax(0,1fr))!important;padding:12px!important}
 html body .workspace>.top,html body .workspace>#overviewStats{grid-column:1/-1!important}
 html body .workspace>#dashboardUsageCard{grid-column:1/-1!important;grid-row:3!important}
 html body .workspace>#panelHealthCard{grid-column:1/-1!important;grid-row:4!important}
 html body .workspace>#overviewStats{grid-template-columns:repeat(2,minmax(0,1fr))!important}
}
@media(max-width:850px){
 html body .app-shell{display:block!important}
 html body .sidebar{width:min(290px,84vw)!important;max-width:84vw!important;padding:18px 12px!important}
 html body .workspace{display:grid!important;grid-template-columns:minmax(0,1fr)!important;gap:10px!important;padding:8px 12px 24px!important}
 html body .workspace>.top{grid-column:1!important;grid-row:auto!important;display:flex!important;flex-wrap:wrap!important;gap:8px!important;padding:8px 0 12px!important}
 html body .workspace>#overviewStats{grid-column:1!important;grid-row:auto!important;display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:8px!important;margin:0!important}
 html body .workspace>#dashboardUsageCard,html body .workspace>#panelHealthCard{grid-column:1!important;grid-row:auto!important;margin:0!important;min-width:0!important;width:100%!important}
 html body .workspace>#dashboardUsageCard>.stats{display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:6px!important}
 html body .workspace>#dashboardUsageCard canvas{max-width:100%!important;height:120px!important}
 html body .workspace>#panelHealthCard #status{display:none!important}
 html body .workspace>#panelHealthCard #dashboardComponentStatus{display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:7px!important}
 html body .workspace>[data-section-page]:not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard):not(.nav-hidden){grid-column:1!important;grid-row:auto!important;margin:0!important;min-width:0!important;width:100%!important}
}

/* Reference-layout correction: let the grid size rows from actual content.
   Fixed row numbers caused the stats and monitoring panels to overlap on rendered screenshots. */
@media(min-width:851px){
 html body .workspace{
   display:grid!important;
   grid-template-columns:repeat(12,minmax(0,1fr))!important;
   grid-auto-flow:row dense!important;
   grid-auto-rows:min-content!important;
   align-content:start!important;
   align-items:start!important;
   gap:12px!important;
 }
 html body .workspace>.top{
   grid-column:1/-1!important;grid-row:auto!important;
   display:flex!important;flex-wrap:wrap!important;
   min-height:0!important;height:auto!important;
   align-items:center!important;gap:10px!important;
   margin:0!important;padding:8px 0 12px!important;
 }
 html body .workspace>#overviewStats{
   grid-column:1/-1!important;grid-row:auto!important;
   display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;
   align-self:start!important;position:relative!important;
   height:auto!important;min-height:0!important;margin:0!important;
 }
 html body .workspace>#dashboardUsageCard{
   grid-column:span 7!important;grid-row:auto!important;
   position:relative!important;inset:auto!important;
   height:auto!important;min-height:0!important;margin:0!important;
 }
 html body .workspace>#panelHealthCard{
   grid-column:span 5!important;grid-row:auto!important;
   position:relative!important;inset:auto!important;
   height:auto!important;min-height:0!important;margin:0!important;
 }
 html body .workspace>#overviewStats>.card{
   position:relative!important;inset:auto!important;
   height:auto!important;min-height:94px!important;
   margin:0!important;min-width:0!important;
 }
 html body .workspace>#dashboardUsageCard .stats{
   display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))!important;
   gap:8px!important;margin:12px 0!important;
 }
 html body .workspace>#dashboardUsageCard .stats>.card{margin:0!important;min-width:0!important}
 html body .workspace>#dashboardUsageCard #usageSparkline{
   display:block!important;width:100%!important;max-width:100%!important;height:150px!important;
 }
 html body .workspace>[data-section-page]:not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard):not(.nav-hidden){
   grid-column:1/-1!important;grid-row:auto!important;position:relative!important;
   inset:auto!important;height:auto!important;min-height:0!important;margin:0 0 12px!important;
 }
}
@media(min-width:851px) and (max-width:1150px){
 html body .workspace>#overviewStats{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body .workspace>#dashboardUsageCard,html body .workspace>#panelHealthCard{grid-column:1/-1!important}
}
@media(max-width:850px){
 html body .workspace{
   display:grid!important;grid-template-columns:minmax(0,1fr)!important;
   grid-auto-flow:row!important;grid-auto-rows:min-content!important;
   align-content:start!important;gap:10px!important;
 }
 html body .workspace>.top,html body .workspace>#overviewStats,
 html body .workspace>#dashboardUsageCard,html body .workspace>#panelHealthCard,
 html body .workspace>[data-section-page]:not(.nav-hidden){
   grid-column:1!important;grid-row:auto!important;
   position:relative!important;inset:auto!important;
   width:100%!important;max-width:100%!important;
   height:auto!important;min-height:0!important;margin:0 0 10px!important;
   box-sizing:border-box!important;
 }
 html body .workspace>.top{display:flex!important;flex-wrap:wrap!important;gap:8px!important}
 html body .workspace>#overviewStats{display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:8px!important}
 html body .workspace>#overviewStats>.card{min-width:0!important;margin:0!important}
 html body .workspace>#dashboardUsageCard .stats{display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:6px!important}
 html body .workspace>#dashboardUsageCard #usageSparkline{width:100%!important;max-width:100%!important;height:120px!important}
 html body .workspace>#panelHealthCard #dashboardComponentStatus{display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:7px!important}
 html body .workspace>#panelHealthCard #recentActivityList{max-height:220px!important;overflow:auto!important}
}

/* Screenshot-driven correction: keep the overview metrics in DOM order and keep the
   RTL sidebar on the right; dense auto-placement had pulled cards out of reference order. */
html body .app-shell{direction:rtl!important}
@media(min-width:851px){
 html body .app-shell{
   display:grid!important;
   grid-template-columns:minmax(0,1fr) 224px!important;
   max-width:1800px!important;
   margin-inline:auto!important;
   align-items:start!important;
 }
 html body .sidebar{
   grid-column:2!important;grid-row:1!important;
   position:sticky!important;right:0!important;left:auto!important;
   width:172px!important;height:100dvh!important;max-height:100dvh!important;
   overflow-y:auto!important;overflow-x:hidden!important;
 }
 html body .workspace{
   grid-column:1!important;grid-row:1!important;
   display:grid!important;
   grid-template-columns:repeat(12,minmax(0,1fr))!important;
   grid-auto-flow:row!important;grid-auto-rows:min-content!important;
   align-content:start!important;align-items:start!important;
   min-width:0!important;width:100%!important;max-width:none!important;
   padding:18px 22px 30px!important;gap:12px!important;
 }
 html body .workspace>.top{grid-column:1/-1!important;grid-row:1!important;min-width:0!important}
 html body .workspace>#overviewStats{grid-column:1/-1!important;grid-row:2!important;order:0!important}
 html body .workspace>#dashboardUsageCard{grid-column:1/span 7!important;grid-row:3!important}
 html body .workspace>#panelHealthCard{grid-column:8/span 5!important;grid-row:3!important}
 html body .workspace>#overviewStats,
 html body .workspace>#dashboardUsageCard,
 html body .workspace>#panelHealthCard{align-self:start!important;position:relative!important;inset:auto!important;height:auto!important}
 html body .workspace>#overviewStats{margin:0!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:10px!important}
 html body .workspace>#dashboardUsageCard .stats{grid-template-columns:repeat(3,minmax(0,1fr))!important}
 html body .workspace>#dashboardUsageCard #usageSparkline{height:155px!important}
 html body .workspace>#panelHealthCard #status{display:none!important}
 html body .workspace>#panelHealthCard #dashboardComponentStatus{display:grid!important;grid-template-columns:1fr!important;gap:8px!important}
 html body .workspace>#panelHealthCard #recentActivityList{max-height:190px!important;overflow:auto!important}
}
@media(min-width:851px) and (max-width:1150px){
 html body .app-shell{grid-template-columns:minmax(0,1fr) 190px!important}
 html body .sidebar{width:190px!important}
 html body .workspace{padding:14px!important}
 html body .workspace>#overviewStats{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body .workspace>#dashboardUsageCard{grid-column:1/-1!important;grid-row:3!important}
 html body .workspace>#panelHealthCard{grid-column:1/-1!important;grid-row:4!important}
}
@media(max-width:850px){
 html body .app-shell{display:block!important;direction:rtl!important}
 html body .sidebar{position:fixed!important;right:0!important;left:auto!important;top:0!important;width:min(290px,84vw)!important;max-width:84vw!important;height:100dvh!important;transform:translateX(105%)!important;z-index:60!important}
 html body .sidebar.open{transform:translateX(0)!important}
 html body .workspace{display:grid!important;grid-template-columns:minmax(0,1fr)!important;grid-auto-flow:row!important;grid-auto-rows:min-content!important;gap:10px!important;padding:8px 12px 24px!important;width:100%!important;max-width:100%!important;box-sizing:border-box!important}
 html body .workspace>.top{grid-column:1!important;grid-row:1!important}
 html body .workspace>#overviewStats{grid-column:1!important;grid-row:2!important;display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:8px!important}
 html body .workspace>#dashboardUsageCard{grid-column:1!important;grid-row:3!important}
 html body .workspace>#panelHealthCard{grid-column:1!important;grid-row:4!important}
 html body .workspace>#overviewStats>.card,html body .workspace>#dashboardUsageCard,html body .workspace>#panelHealthCard{min-width:0!important;max-width:100%!important;margin:0!important;box-sizing:border-box!important}
 html body .workspace>#dashboardUsageCard #usageSparkline{width:100%!important;max-width:100%!important;height:125px!important}
 html body .workspace>#panelHealthCard #dashboardComponentStatus{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body .workspace>.top .tools{display:flex!important;flex-wrap:wrap!important;max-width:100%!important;gap:6px!important}
 html body .workspace>.top .tools input{width:min(100%,220px)!important;flex:1 1 140px!important}
}

/* Screenshot audit v2: use explicit named grid rows so the overview can never be painted
   underneath the resource/status cards. The approved references place navigation on the left. */
@media(min-width:851px){
 html body .app-shell{
   display:grid!important;
   grid-template-columns:172px minmax(0,1fr)!important;
   grid-template-rows:minmax(100vh,auto)!important;
   direction:ltr!important;
   align-items:stretch!important;
 }
 html body .app-shell>.sidebar{
   grid-column:1!important;grid-row:1!important;
   position:sticky!important;top:0!important;left:0!important;right:auto!important;
   width:172px!important;height:100vh!important;max-height:100vh!important;
   align-self:start!important;overflow-y:auto!important;
 }
 html body .app-shell>.workspace{
   grid-column:2!important;grid-row:1!important;direction:rtl!important;
   display:grid!important;
   grid-template-columns:repeat(12,minmax(0,1fr))!important;
   grid-template-rows:auto auto auto auto!important;
   grid-auto-flow:row!important;grid-auto-rows:min-content!important;
   align-content:start!important;align-items:start!important;
   min-width:0!important;width:100%!important;max-width:none!important;
   padding:16px 20px 28px!important;gap:12px!important;
 }
 html body .workspace>.top{
   grid-column:1/-1!important;grid-row:1!important;
   position:relative!important;inset:auto!important;transform:none!important;
   height:auto!important;min-height:0!important;margin:0!important;
 }
 html body .workspace>#overviewStats{
   grid-column:1/-1!important;grid-row:2!important;
   position:relative!important;inset:auto!important;transform:none!important;float:none!important;
   height:auto!important;min-height:0!important;margin:0!important;
   display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;
   gap:10px!important;align-self:start!important;
 }
 html body .workspace>#dashboardUsageCard{
   grid-column:6/-1!important;grid-row:3!important;
   position:relative!important;inset:auto!important;transform:none!important;float:none!important;
   height:auto!important;min-height:0!important;margin:0!important;align-self:start!important;
 }
 html body .workspace>#panelHealthCard{
   grid-column:1/span 5!important;grid-row:3!important;
   position:relative!important;inset:auto!important;transform:none!important;float:none!important;
   height:auto!important;min-height:0!important;margin:0!important;align-self:start!important;
 }
 html body .workspace>#overviewStats>.card{min-width:0!important;min-height:100px!important;margin:0!important}
 html body .workspace>#dashboardUsageCard .stats{display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:8px!important;margin:12px 0!important}
 html body .workspace>#dashboardUsageCard .stats>.card{margin:0!important;min-width:0!important}
 html body .workspace>#dashboardUsageCard #usageSparkline{display:block!important;width:100%!important;height:150px!important}
 html body .workspace>#panelHealthCard #status{display:none!important}
 html body .workspace>#panelHealthCard #dashboardComponentStatus{display:grid!important;grid-template-columns:1fr!important;gap:8px!important}
 html body .workspace>#panelHealthCard #recentActivityList{max-height:190px!important;overflow:auto!important}
 html body .workspace>section[data-section-page]:not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard):not(.nav-hidden){
   grid-column:1/-1!important;grid-row:auto!important;position:relative!important;inset:auto!important;
   transform:none!important;float:none!important;height:auto!important;min-height:0!important;margin:0 0 12px!important;
 }
}
@media(min-width:851px) and (max-width:1150px){
 html body .app-shell{grid-template-columns:190px minmax(0,1fr)!important}
 html body .app-shell>.sidebar{width:190px!important}
 html body .workspace{padding:12px!important}
 html body .workspace>#overviewStats{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body .workspace>#dashboardUsageCard{grid-column:1/-1!important;grid-row:3!important}
 html body .workspace>#panelHealthCard{grid-column:1/-1!important;grid-row:4!important}
}
@media(max-width:850px){
 html body .app-shell{display:block!important;direction:ltr!important}
 html body .app-shell>.sidebar{position:fixed!important;top:0!important;right:0!important;left:auto!important;width:min(290px,84vw)!important;max-width:84vw!important;height:100dvh!important;transform:translateX(105%)!important;z-index:60!important}
 html body .app-shell>.sidebar.open{transform:translateX(0)!important}
 html body .app-shell>.workspace{display:grid!important;grid-template-columns:minmax(0,1fr)!important;grid-template-rows:auto auto auto auto!important;grid-auto-flow:row!important;grid-auto-rows:min-content!important;gap:10px!important;padding:8px 12px 24px!important;width:100%!important;max-width:100%!important;box-sizing:border-box!important;direction:rtl!important}
 html body .workspace>.top{grid-column:1!important;grid-row:1!important}
 html body .workspace>#overviewStats{grid-column:1!important;grid-row:2!important;display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:8px!important}
 html body .workspace>#dashboardUsageCard{grid-column:1!important;grid-row:3!important}
 html body .workspace>#panelHealthCard{grid-column:1!important;grid-row:4!important}
 html body .workspace>#overviewStats,html body .workspace>#dashboardUsageCard,html body .workspace>#panelHealthCard{position:relative!important;inset:auto!important;transform:none!important;width:100%!important;max-width:100%!important;height:auto!important;min-height:0!important;margin:0 0 10px!important;box-sizing:border-box!important}
 html body .workspace>#dashboardUsageCard #usageSparkline{width:100%!important;max-width:100%!important;height:125px!important}
 html body .workspace>#panelHealthCard #dashboardComponentStatus{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body .workspace>section[data-section-page]:not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard):not(.nav-hidden){grid-column:1!important;grid-row:auto!important;position:relative!important;inset:auto!important;transform:none!important;width:100%!important;max-width:100%!important;height:auto!important;min-height:0!important;margin:0 0 10px!important}
}

/* Reference fidelity pass: compact left rail and tighter glass dashboard surfaces. */
@media(min-width:1151px){
 html body main.app-shell{grid-template-columns:172px minmax(0,1fr)!important}
 html body main.app-shell>aside.sidebar{width:172px!important;padding:14px 8px!important}
 html body main.app-shell>.workspace{padding:14px 18px 28px!important;gap:10px!important}
 html body main.app-shell>.workspace>#overviewStats{gap:8px!important}
 html body main.app-shell>.workspace>#overviewStats>.card{padding:12px 10px!important}
}
/* Sidebar brand alignment is defined once in ABYSS_FINAL_LAYOUT_CSS. */
html body main.app-shell>aside.sidebar .brand-name{font-size:11px!important;letter-spacing:.08em!important}
html body main.app-shell>aside.sidebar .side-caption{font-size:10px!important;margin:8px 0 6px!important}
html body main.app-shell>aside.sidebar .side-nav{gap:4px!important}
html body main.app-shell>aside.sidebar .nav-item{min-height:34px!important;padding:8px 7px!important;gap:7px!important;font-size:11px!important;line-height:1.35!important;border-radius:9px!important}
html body main.app-shell>aside.sidebar .nav-icon{width:18px!important;min-width:18px!important;font-size:14px!important}
html body main.app-shell>aside.sidebar .side-footer{font-size:10px!important}
html body main.app-shell>.workspace>.top{padding-bottom:10px!important}
html body main.app-shell>.workspace>.top .tools{gap:6px!important}
html body main.app-shell>.workspace>.top .tools button,
html body main.app-shell>.workspace>.top .tools input{min-height:34px!important;padding:7px 10px!important;font-size:11px!important}
html body main.app-shell>.workspace .card{border-color:rgba(190,198,211,.18)!important;background:linear-gradient(145deg,rgba(24,26,31,.88),rgba(8,9,12,.94))!important;box-shadow:inset 0 1px 0 rgba(255,255,255,.035),0 12px 30px rgba(0,0,0,.2)!important}
html body main.app-shell>.workspace #overviewStats .num{font-size:clamp(20px,1.8vw,30px)!important}
/* Last-cascade layout fix: the older repair layer set .workspace to display:block!important,
   which silently disabled all grid-row assignments and stacked dashboard cards at y=173. */
@media(min-width:851px){
 html body main.app-shell{display:grid!important;grid-template-columns:172px minmax(0,1fr)!important;grid-template-rows:minmax(100vh,auto)!important;direction:ltr!important;align-items:stretch!important}
 html body main.app-shell>aside.sidebar{grid-column:1!important;grid-row:1!important;position:sticky!important;top:0!important;left:0!important;right:auto!important;width:172px!important;height:100vh!important;max-height:100vh!important;transform:none!important;align-self:start!important}
 html body main.app-shell>.workspace{grid-column:2!important;grid-row:1!important;direction:rtl!important;display:grid!important;grid-template-columns:repeat(12,minmax(0,1fr))!important;grid-template-rows:auto auto auto!important;grid-auto-flow:row!important;grid-auto-rows:min-content!important;align-content:start!important;align-items:start!important;min-width:0!important;width:100%!important;max-width:none!important;margin:0!important;padding:18px 22px 30px!important;gap:12px!important}
 html body main.app-shell>.workspace>.top{grid-column:1/-1!important;grid-row:1!important;position:relative!important;inset:auto!important;height:auto!important;margin:0!important;min-width:0!important}
 html body main.app-shell>.workspace>#overviewStats{grid-column:1/-1!important;grid-row:2!important;position:relative!important;inset:auto!important;transform:none!important;float:none!important;width:100%!important;height:auto!important;min-height:0!important;margin:0!important;display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:10px!important;align-self:start!important}
 html body main.app-shell>.workspace>#dashboardUsageCard{grid-column:6/-1!important;grid-row:3!important;position:relative!important;inset:auto!important;transform:none!important;float:none!important;width:100%!important;max-width:100%!important;height:auto!important;min-height:0!important;margin:0!important;align-self:start!important}
 html body main.app-shell>.workspace>#panelHealthCard{grid-column:1/span 5!important;grid-row:3!important;position:relative!important;inset:auto!important;transform:none!important;float:none!important;width:100%!important;max-width:100%!important;height:auto!important;min-height:0!important;margin:0!important;align-self:start!important}
 html body main.app-shell>.workspace>#overviewStats>.card{min-width:0!important;margin:0!important}
 html body main.app-shell>.workspace>#dashboardUsageCard>.stats{display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:8px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{display:block!important;width:100%!important;height:150px!important}
 html body main.app-shell>.workspace>#panelHealthCard #status{display:none!important}
 html body main.app-shell>.workspace>#panelHealthCard #dashboardComponentStatus{display:grid!important;grid-template-columns:1fr!important;gap:8px!important}
 html body main.app-shell>.workspace>section[data-section-page]:not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard):not(.nav-hidden){grid-column:1/-1!important;grid-row:auto!important;position:relative!important;inset:auto!important;transform:none!important;float:none!important;height:auto!important;min-height:0!important;margin:0 0 12px!important}
}
@media(min-width:851px) and (max-width:1150px){
 html body main.app-shell{grid-template-columns:190px minmax(0,1fr)!important}
 html body main.app-shell>aside.sidebar{width:190px!important}
 html body main.app-shell>.workspace{padding:12px!important}
 html body main.app-shell>.workspace>#overviewStats{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body main.app-shell>.workspace>#dashboardUsageCard{grid-column:1/-1!important;grid-row:3!important}
 html body main.app-shell>.workspace>#panelHealthCard{grid-column:1/-1!important;grid-row:4!important}
}
@media(max-width:850px){
 html body main.app-shell{display:block!important;direction:ltr!important}
 html body main.app-shell>aside.sidebar{position:fixed!important;top:0!important;right:0!important;left:auto!important;width:min(290px,84vw)!important;max-width:84vw!important;height:100dvh!important;transform:translateX(105%)!important;z-index:10011!important}
 html body main.app-shell>aside.sidebar.open{transform:translateX(0)!important}
 html body main.app-shell>.workspace{display:grid!important;grid-template-columns:minmax(0,1fr)!important;grid-template-rows:auto auto auto auto!important;grid-auto-flow:row!important;grid-auto-rows:min-content!important;gap:10px!important;padding:8px 12px 24px!important;width:100%!important;max-width:100%!important;box-sizing:border-box!important;direction:rtl!important}
 html body main.app-shell>.workspace>.top{grid-column:1!important;grid-row:1!important}
 html body main.app-shell>.workspace>#overviewStats{grid-column:1!important;grid-row:2!important;display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:8px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard{grid-column:1!important;grid-row:3!important}
 html body main.app-shell>.workspace>#panelHealthCard{grid-column:1!important;grid-row:4!important}
 html body main.app-shell>.workspace>#overviewStats,html body main.app-shell>.workspace>#dashboardUsageCard,html body main.app-shell>.workspace>#panelHealthCard{position:relative!important;inset:auto!important;transform:none!important;width:100%!important;max-width:100%!important;height:auto!important;min-height:0!important;margin:0 0 10px!important;box-sizing:border-box!important}
 html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{width:100%!important;max-width:100%!important;height:125px!important}
 html body main.app-shell>.workspace>#panelHealthCard #dashboardComponentStatus{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body main.app-shell>.workspace>section[data-section-page]:not(#overviewStats):not(#dashboardUsageCard):not(#panelHealthCard):not(#dashboardQuickCard):not(.nav-hidden){grid-column:1!important;grid-row:auto!important;position:relative!important;inset:auto!important;transform:none!important;width:100%!important;max-width:100%!important;height:auto!important;min-height:0!important;margin:0 0 10px!important}
}

/* Final reference polish: black starfield, restrained orbit, readable Persian navigation. */
html body:has(.login-layout){background:#050506!important;background-image:radial-gradient(1px 1px at 8% 17%,rgba(230,232,237,.62) 98%,transparent),radial-gradient(1px 1px at 21% 72%,rgba(230,232,237,.4) 98%,transparent),radial-gradient(1px 1px at 36% 33%,rgba(230,232,237,.48) 98%,transparent),radial-gradient(1px 1px at 57% 16%,rgba(230,232,237,.38) 98%,transparent),radial-gradient(1px 1px at 73% 62%,rgba(230,232,237,.42) 98%,transparent),radial-gradient(1px 1px at 89% 29%,rgba(230,232,237,.52) 98%,transparent),radial-gradient(1px 1px at 94% 83%,rgba(230,232,237,.35) 98%,transparent),linear-gradient(128deg,transparent 0 24%,rgba(190,193,200,.035) 24.08%,transparent 24.22% 68%,rgba(190,193,200,.025) 68.08%,transparent 68.24%),#050506!important;background-size:100% 100%!important}
html body:has(.login-layout) .login-visual .visual-orbit{top:15%!important;left:7%!important;width:min(39vw,440px)!important;opacity:.17!important;border-color:rgba(190,193,200,.16)!important;box-shadow:0 0 80px rgba(190,193,200,.025),inset 0 0 55px rgba(190,193,200,.02)!important}
html body:has(.login-layout) .login-visual .visual-orbit:before{border-color:rgba(205,207,213,.17)!important}
html body:has(.login-layout) .login-visual .visual-orbit:after{border-color:rgba(218,220,225,.24)!important}
html body main.app-shell>aside.sidebar .nav-item{font-size:12px!important;line-height:1.45!important;padding:8px 9px!important;gap:7px!important}
html body main.app-shell>aside.sidebar .nav-icon{width:21px!important;flex:0 0 21px!important;font-size:14px!important}
html body main.app-shell>.workspace>.top .tools button,
html body main.app-shell>.workspace>.top .tools input{font-size:12px!important}
@media(max-width:700px){html body:has(.login-layout) .login-visual .visual-orbit{top:4%!important;left:-10%!important;width:72vw!important;opacity:.13!important}}

/* Compact desktop dashboard: match the reference's dense, three-zone overview. */
@media(min-width:1151px){
 html body main.app-shell>.workspace{gap:12px!important}
 html body main.app-shell>.workspace>#overviewStats>.card{padding:15px!important;min-height:96px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard{padding:15px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{height:88px!important;max-height:88px!important;margin-top:3px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard>.stats{gap:8px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard>.stats>.card{padding:10px!important}
 html body main.app-shell>.workspace>#panelHealthCard{padding:15px!important}
 html body main.app-shell>.workspace>#panelHealthCard #dashboardComponentStatus{gap:7px!important}
 html body main.app-shell>.workspace>#panelHealthCard #dashboardComponentStatus>*{min-height:36px!important;padding:7px 10px!important}
 html body main.app-shell>.workspace>#panelHealthCard .event-item,
 html body main.app-shell>.workspace>#panelHealthCard .activity-item{padding:9px 11px!important;margin-top:7px!important}
}

/* Compact protocol choices and event rows without reducing tap targets on mobile. */
@media(min-width:1151px){
 html body main.app-shell>.workspace>#createServiceCard #clientProfileChoices.profile-grid{grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:9px!important}
 html body main.app-shell>.workspace>#createServiceCard #clientProfileChoices .profile-setting{min-height:46px!important;padding:10px 12px!important;border-radius:13px!important}
 html body main.app-shell>.workspace>#panelHealthCard #recentActivityList>div{padding:9px 11px!important;margin:6px 0 0!important;min-height:0!important;border-radius:12px!important}
 html body main.app-shell>.workspace>#panelHealthCard .section-title[style*="margin-top"]{margin-top:12px!important}
}
@media(min-width:851px) and (max-width:1150px){
 html body main.app-shell>.workspace>#createServiceCard #clientProfileChoices.profile-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}
}
@media(max-width:700px){
 html body main.app-shell>.workspace>#createServiceCard #clientProfileChoices.profile-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:8px!important}
 html body main.app-shell>.workspace>#createServiceCard #clientProfileChoices .profile-setting{min-height:44px!important;padding:9px!important}
}

/* Three-card dashboard row mirrors the approved overview composition. */
@media(min-width:1151px){
 html body main.app-shell>.workspace>#dashboardUsageCard:not(.nav-hidden){grid-column:span 5!important;min-width:0!important}
 html body main.app-shell>.workspace>#panelHealthCard:not(.nav-hidden){grid-column:span 3!important;min-width:0!important}
 html body main.app-shell>.workspace>#dashboardQuickCard:not(.nav-hidden){grid-column:span 4!important;min-width:0!important}
 html body main.app-shell>.workspace>#dashboardQuickCard{padding:15px!important;min-height:320px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard .quick-detail-list{display:grid!important;gap:8px!important;margin-top:10px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard .quick-detail-row{display:flex!important;align-items:center!important;justify-content:space-between!important;gap:12px!important;padding:10px 11px!important;min-width:0!important;border:1px solid var(--ab-line)!important;border-radius:12px!important;background:rgba(255,255,255,.018)!important}
 html body main.app-shell>.workspace>#dashboardQuickCard .quick-detail-row strong{font-size:12px!important;font-weight:600!important;text-align:left!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList{max-height:245px!important;overflow:auto!important;padding-inline-end:2px!important}
 html body:has(.login-layout) .login-visual .visual-orbit{top:18%!important;left:9%!important;transform:none!important;width:min(31vw,400px)!important;opacity:.22!important}
}
@media(min-width:851px) and (max-width:1150px){
 html body main.app-shell>.workspace>#dashboardUsageCard:not(.nav-hidden){grid-column:span 7!important}
 html body main.app-shell>.workspace>#panelHealthCard:not(.nav-hidden){grid-column:span 5!important}
 html body main.app-shell>.workspace>#dashboardQuickCard:not(.nav-hidden){grid-column:1/-1!important}
}
@media(max-width:850px){
 html body main.app-shell>.workspace>#dashboardQuickCard:not(.nav-hidden){grid-column:1/-1!important}
 html body:has(.login-layout) .login-visual .visual-orbit{transform:translateX(-50%)!important}
}

/* Reference layout: explicit RTL grid lines prevent legacy auto-placement rules
   from pushing the quick-details card onto a second row. */
@media(min-width:1151px){
 html body main.app-shell>.workspace>#dashboardQuickCard:not(.nav-hidden){
   order:0!important;grid-column:1 / span 4!important;grid-row:3!important;
   min-width:0!important;min-height:0!important;width:auto!important;
 }
 html body main.app-shell>.workspace>#panelHealthCard:not(.nav-hidden){
   order:0!important;grid-column:5 / span 3!important;grid-row:3!important;
   min-width:0!important;width:auto!important;
 }
 html body main.app-shell>.workspace>#dashboardUsageCard:not(.nav-hidden){
   order:0!important;grid-column:8 / span 5!important;grid-row:3!important;
   min-width:0!important;width:auto!important;
 }
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList{max-height:205px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard .quick-detail-row strong{max-width:68%!important;overflow:hidden!important;text-overflow:ellipsis!important;white-space:nowrap!important}
}
/* Keep sidebar navigation and creator links in normal flow; never let the footer overlap the last menu item. */
html body main.app-shell>aside.sidebar{
 display:flex!important;flex-direction:column!important;align-items:stretch!important;
 overflow-y:auto!important;overflow-x:hidden!important;overscroll-behavior:contain!important;
 scrollbar-gutter:stable!important;box-sizing:border-box!important;
}
html body main.app-shell>aside.sidebar>.side-nav{
 display:grid!important;grid-template-columns:minmax(0,1fr)!important;
 gap:4px!important;flex:0 0 auto!important;position:relative!important;
}
html body main.app-shell>aside.sidebar>.side-nav>.nav-item{
 position:relative!important;flex:0 0 auto!important;box-sizing:border-box!important;
 margin:0!important;transform:none!important;min-width:0!important;
}
html body main.app-shell>aside.sidebar>.side-caption:nth-last-child(2){
 flex:0 0 auto!important;margin:14px 0 4px!important;padding-top:10px!important;
 border-top:1px solid var(--ab-line)!important;
}
html body main.app-shell>aside.sidebar>.abyss-utility-links{
 position:relative!important;inset:auto!important;flex:0 0 auto!important;
 margin:10px 0 12px!important;padding-bottom:6px!important;
}
@media(max-width:850px){
 html body main.app-shell>aside.sidebar{
   height:100dvh!important;max-height:100dvh!important;min-height:0!important;
   padding-top:max(12px,env(safe-area-inset-top))!important;
   padding-bottom:max(12px,env(safe-area-inset-bottom))!important;
   overflow:hidden!important;
 }
 html body main.app-shell>aside.sidebar>.side-nav{
   flex:1 1 auto!important;min-height:0!important;overflow-y:auto!important;
   overscroll-behavior:contain!important;scrollbar-width:thin!important;
   padding-bottom:8px!important;
 }
 html body main.app-shell>aside.sidebar>.side-caption:nth-last-child(2){flex:0 0 auto!important}
 html body main.app-shell>aside.sidebar>.abyss-utility-links{
   flex:0 0 auto!important;gap:6px!important;margin-top:8px!important;
   padding-bottom:0!important;
 }
 html body main.app-shell>aside.sidebar>.abyss-utility-links a{max-width:100%!important}
}
/* Keep mobile controls usable without turning each toolbar action into a full-width row. */
@media(max-width:850px){
 html body main.app-shell>.workspace>.top{display:grid!important;grid-template-columns:minmax(0,1fr)!important;gap:8px!important;min-width:0!important}
 html body main.app-shell>.workspace>.top>.mint{display:none!important}
 html body main.app-shell>.workspace>.top>.tools{display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;align-items:center!important;gap:6px!important;width:100%!important;min-width:0!important}
 html body main.app-shell>.workspace>.top>.tools>*{min-width:0!important;max-width:100%!important;box-sizing:border-box!important;font-size:11px!important;padding:8px 4px!important;white-space:normal!important;overflow-wrap:anywhere!important;line-height:1.25!important;min-height:32px!important}
 html body main.app-shell>.workspace>.top>.tools>.top-tools-search{grid-column:1/-1!important;width:100%!important}
 html body main.app-shell>.workspace>.top>.tools>.account-badge{grid-column:span 2!important;justify-content:center!important}
 html body main.app-shell>.workspace>.top>.tools>button{flex:none!important}
 html body main.app-shell>.workspace>.top>.tools>button[data-i18n="changePassword"],
 html body main.app-shell>.workspace>.top>.tools>button[data-i18n="refresh"],
 html body main.app-shell>.workspace>.top>.tools>button[data-i18n="logout"]{padding-inline:2px!important}
}
@media(min-width:851px) and (max-width:1150px){
 /* Tablet: put chart and service health on one row; details occupy the next row. */
 html body main.app-shell>.workspace>#dashboardUsageCard:not(.nav-hidden){
   order:0!important;grid-column:6 / span 7!important;grid-row:3!important;
   width:auto!important;min-width:0!important;
 }
 html body main.app-shell>.workspace>#panelHealthCard:not(.nav-hidden){
   order:0!important;grid-column:1 / span 5!important;grid-row:3!important;
   width:auto!important;min-width:0!important;
 }
 html body main.app-shell>.workspace>#dashboardQuickCard:not(.nav-hidden){
   order:0!important;grid-column:1 / -1!important;grid-row:4!important;
   width:auto!important;min-width:0!important;
 }
}

/* Keep the toolbar's visual order aligned with the reference: search at left, status/actions at right. */
@media(min-width:851px){
 html body main.app-shell>.workspace>.top>.tools{direction:ltr!important}
 html body main.app-shell>.workspace>.top>.tools>*{direction:rtl!important}
 html body main.app-shell>.workspace>.top>.section-heading{justify-self:end!important;text-align:left!important}
 html body main.app-shell>.workspace>#overviewStats>.card:has(#dashboardTraffic){grid-column:3!important;grid-row:1!important}
 html body main.app-shell>.workspace>#overviewStats>.card:has(#xray){grid-column:4!important;grid-row:1!important}
}
/* Reference-matching pass: simplify the rail and compact the header/cards without removing controls. */
@media(min-width:851px){
 html body main.app-shell>.workspace>.top{display:grid!important;grid-template-columns:minmax(0,1fr)!important;grid-template-rows:auto auto!important;align-items:center!important;gap:7px!important;padding:4px 0 8px!important}
 html body main.app-shell>.workspace>.top>.abyss-brand-row,html body main.app-shell>.workspace>.top>.mint{display:none!important}
 html body main.app-shell>.workspace>.top>.tools{grid-row:1!important;grid-column:1!important;display:flex!important;flex-wrap:nowrap!important;justify-content:flex-start!important;align-items:center!important;gap:7px!important;width:100%!important;min-width:0!important;overflow-x:auto!important;padding:2px 0 5px!important;scrollbar-width:thin!important}
 html body main.app-shell>.workspace>.top>.tools>*{flex:0 0 auto!important;white-space:nowrap!important}
 html body main.app-shell>.workspace>.top>.tools>.top-tools-search{width:190px!important;flex:0 1 190px!important}
 html body main.app-shell>.workspace>.top>.section-heading{grid-row:2!important;grid-column:1!important;justify-self:start!important;align-self:center!important;font-size:18px!important;font-weight:700!important;margin:0!important;padding:4px 0!important}
 html body main.app-shell>aside.sidebar .side-nav>.nav-item{background:transparent!important;border-color:transparent!important;box-shadow:none!important;border-radius:9px!important;min-height:35px!important;padding:7px 9px!important;transition:background .16s ease,border-color .16s ease!important}
 html body main.app-shell>aside.sidebar .side-nav>.nav-item:hover{background:rgba(255,255,255,.045)!important;border-color:rgba(255,255,255,.06)!important}
 html body main.app-shell>aside.sidebar .side-nav>.nav-item.active{background:linear-gradient(90deg,rgba(230,232,237,.105),rgba(230,232,237,.035))!important;border-color:rgba(230,232,237,.13)!important;box-shadow:inset -2px 0 0 rgba(225,227,232,.78)!important}
 html body main.app-shell>.workspace>#overviewStats{direction:ltr!important;grid-template-columns:repeat(4,minmax(0,1fr))!important}
 html body main.app-shell>.workspace>#overviewStats>.card{direction:rtl!important;text-align:right!important}
 html body main.app-shell>.workspace>#dashboardUsageCard{min-height:0!important}
 html body main.app-shell>.workspace>#dashboardUsageCard>.stats{margin:8px 0!important}
 html body main.app-shell>.workspace>#dashboardUsageCard>.stats>.card{padding:8px!important;min-height:66px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard>.stats>.card .num{font-size:21px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{height:112px!important;max-height:112px!important;margin-top:3px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard #chartLegend{margin-top:4px!important}
 html body main.app-shell>.workspace>#panelHealthCard #dashboardComponentStatus>*{min-height:31px!important;padding:5px 9px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard{min-height:0!important}
 html body main.app-shell>.workspace>#dashboardQuickCard .quick-detail-row{padding:7px 9px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList{max-height:165px!important}
}
html body main.app-shell{background-image:radial-gradient(1px 1px at 7% 13%,rgba(235,237,242,.32) 98%,transparent),radial-gradient(1px 1px at 19% 64%,rgba(235,237,242,.22) 98%,transparent),radial-gradient(1px 1px at 32% 27%,rgba(235,237,242,.25) 98%,transparent),radial-gradient(1px 1px at 48% 79%,rgba(235,237,242,.18) 98%,transparent),radial-gradient(1px 1px at 67% 18%,rgba(235,237,242,.24) 98%,transparent),radial-gradient(1px 1px at 81% 53%,rgba(235,237,242,.22) 98%,transparent),radial-gradient(1px 1px at 93% 33%,rgba(235,237,242,.27) 98%,transparent)!important;background-size:100% 100%!important;background-repeat:no-repeat!important}
@media(max-width:850px){
 html body main.app-shell>.workspace>.top{display:grid!important;grid-template-columns:minmax(0,1fr)!important;grid-template-rows:auto auto!important;gap:7px!important;padding:0 0 8px!important}
 html body main.app-shell>.workspace>.top>.abyss-brand-row,html body main.app-shell>.workspace>.top>.mint{display:none!important}
 html body main.app-shell>.workspace>.top>.section-heading{grid-row:1!important;grid-column:1!important;justify-self:start!important;font-size:18px!important;margin:0!important;padding:3px 0!important}
 html body main.app-shell>.workspace>.top>.tools{grid-row:2!important;grid-column:1!important;display:flex!important;flex-wrap:nowrap!important;overflow-x:auto!important;overflow-y:hidden!important;gap:6px!important;width:100%!important;padding:2px 0 7px!important;scrollbar-width:none!important}
 html body main.app-shell>.workspace>.top>.tools::-webkit-scrollbar{display:none!important}
 html body main.app-shell>.workspace>.top>.tools>*{flex:0 0 auto!important;min-width:36px!important;max-width:none!important;width:auto!important;white-space:nowrap!important;overflow-wrap:normal!important;padding:8px 10px!important;min-height:38px!important;font-size:11px!important}
 html body main.app-shell>.workspace>.top>.tools>.top-tools-search{flex:0 0 145px!important;width:145px!important}
 html body main.app-shell>.workspace>.top>.tools>button[data-i18n="refresh"]{display:none!important}
 html body main.app-shell>.workspace>.top>.tools>.account-badge{flex:0 0 auto!important;grid-column:auto!important}
 html body main.app-shell>.workspace>#overviewStats{direction:ltr!important}
 html body main.app-shell>.workspace>#overviewStats>.card{direction:rtl!important;text-align:right!important}
 html body main.app-shell>aside.sidebar .side-nav>.nav-item{background:transparent!important;border-color:transparent!important;box-shadow:none!important}
 html body main.app-shell>aside.sidebar .side-nav>.nav-item.active{background:rgba(235,237,242,.09)!important;border-color:rgba(235,237,242,.12)!important}
}


@media(min-width:851px){html body main.app-shell>.workspace>.top>.section-heading{justify-self:end!important;text-align:left!important}}

@media(max-width:850px){
 html body main.app-shell>.workspace>.top{grid-template-rows:auto auto auto!important}
 html body main.app-shell>.workspace>.top>.abyss-brand-row{
   display:flex!important;grid-row:1!important;grid-column:1!important;justify-self:center!important;
   align-items:center!important;gap:6px!important;margin:0 auto 2px!important;
   font-size:10px!important;letter-spacing:.12em!important;max-width:100%!important;
 }
 html body main.app-shell>.workspace>.top>.abyss-brand-row .abyss-logo-mark{width:23px!important;height:23px!important;flex:0 0 23px!important}
 html body main.app-shell>.workspace>.top>.abyss-brand-row .brand-name{font-size:10px!important;line-height:1.2!important}
 html body main.app-shell>.workspace>.top>.abyss-brand-row .brand-name small{font-size:8px!important}
 html body main.app-shell>.workspace>.top>.section-heading{grid-row:2!important}
 html body main.app-shell>.workspace>.top>.tools{grid-row:3!important}
}

/* Restore the wordmark beneath the eclipse, as shown in the supplied login reference. */
html body:has(.login-layout) .login-visual .visual-eyebrow{
 display:block!important;position:absolute!important;z-index:2!important;
 top:calc(18% + min(31vw,400px) + 12px)!important;left:9%!important;
 width:min(31vw,400px)!important;text-align:center!important;
 color:rgba(238,239,242,.92)!important;font-size:23px!important;
 font-weight:500!important;letter-spacing:.22em!important;line-height:1.5!important;
}
html body:has(.login-layout) .login-visual h2{
 display:block!important;position:absolute!important;z-index:2!important;
 top:calc(18% + min(31vw,400px) + 47px)!important;left:9%!important;
 width:min(31vw,400px)!important;text-align:center!important;
 color:rgba(211,213,219,.76)!important;font-size:10px!important;
 font-weight:500!important;letter-spacing:.32em!important;line-height:1.5!important;margin:0!important;
}
html body:has(.login-layout) .login-visual p{display:none!important}
html body:has(.login-layout){
 background-color:#030304!important;
 background-image:
 radial-gradient(1px 1px at 4% 12%,rgba(237,239,244,.62) 98%,transparent),
 radial-gradient(1px 1px at 9% 69%,rgba(237,239,244,.38) 98%,transparent),
 radial-gradient(1px 1px at 16% 28%,rgba(237,239,244,.48) 98%,transparent),
 radial-gradient(1px 1px at 22% 84%,rgba(237,239,244,.3) 98%,transparent),
 radial-gradient(1px 1px at 29% 11%,rgba(237,239,244,.42) 98%,transparent),
 radial-gradient(1px 1px at 37% 57%,rgba(237,239,244,.34) 98%,transparent),
 radial-gradient(1px 1px at 44% 23%,rgba(237,239,244,.32) 98%,transparent),
 radial-gradient(1px 1px at 51% 91%,rgba(237,239,244,.3) 98%,transparent),
 radial-gradient(1px 1px at 63% 13%,rgba(237,239,244,.48) 98%,transparent),
 radial-gradient(1px 1px at 72% 73%,rgba(237,239,244,.36) 98%,transparent),
 radial-gradient(1px 1px at 82% 36%,rgba(237,239,244,.4) 98%,transparent),
 radial-gradient(1px 1px at 94% 18%,rgba(237,239,244,.5) 98%,transparent),
 radial-gradient(1px 1px at 96% 86%,rgba(237,239,244,.3) 98%,transparent),
 linear-gradient(128deg,transparent 0 24%,rgba(190,193,200,.035) 24.08%,transparent 24.22% 68%,rgba(190,193,200,.025) 68.08%,transparent 68.24%),#030304!important;
 background-size:100% 100%!important;background-repeat:no-repeat!important;
}
@media(max-width:850px){
 html body:has(.login-layout) .login-visual .visual-eyebrow,
 html body:has(.login-layout) .login-visual h2{display:none!important}
}

html body main.app-shell>aside.sidebar .nav-icon{display:inline-flex!important;align-items:center!important;justify-content:center!important;line-height:1!important;color:rgba(222,224,230,.78)!important}
html body main.app-shell>aside.sidebar .nav-icon svg{display:block!important;width:17px!important;height:17px!important;stroke:currentColor!important;fill:none!important;stroke-width:1.55!important;stroke-linecap:round!important;stroke-linejoin:round!important;flex:0 0 17px!important}

/* Tighten the login eclipse scale and keep the form itself free of a duplicate wordmark. */
html body:has(.login-layout) .login-visual .visual-orbit{
 top:12%!important;left:9%!important;width:min(20vw,280px)!important;
 opacity:.3!important;filter:drop-shadow(0 0 22px rgba(220,222,230,.10))!important;
}
html body:has(.login-layout) .login-visual .visual-eyebrow{
 top:calc(12% + min(20vw,280px) + 8px)!important;
 left:9%!important;width:min(20vw,280px)!important;
 font-size:21px!important;letter-spacing:.15em!important;
}
html body:has(.login-layout) .login-visual h2{
 top:calc(12% + min(20vw,280px) + 39px)!important;
 left:9%!important;width:min(20vw,280px)!important;
}
@media(min-width:1101px){html body .login-layout>.card .login-brand{display:none!important}}
@media(min-width:701px) and (max-width:1100px){
 html body .login-layout>.card .login-brand{
  display:flex!important;justify-content:center!important;align-items:center!important;
  margin:0 auto 18px!important;gap:10px!important;
 }
 html body .login-layout>.card .login-brand .abyss-logo-image{
  width:48px!important;height:48px!important;flex:0 0 48px!important;
 }
 html body .login-layout>.card .login-brand .brand-name{
  display:grid!important;gap:2px!important;font-size:12px!important;
 }
}
@media(max-width:700px){
 html body .login-layout>.card .login-brand{
  display:flex!important;justify-content:center!important;align-items:center!important;
  margin:0 auto 16px!important;gap:10px!important;
 }
 html body .login-layout>.card .login-brand .abyss-logo-image{
  width:48px!important;height:48px!important;flex:0 0 48px!important;
 }
 html body .login-layout>.card .login-brand .brand-name{
  display:grid!important;gap:2px!important;font-size:12px!important;
 }
}
@media(max-width:850px){
 html body:has(.login-layout) .login-visual .visual-orbit{width:72vw!important;top:4%!important;left:14%!important}
}

/* Reference user-management split view: compact table plus persistent detail inspector. */
.clients-layout{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(250px,.8fr);gap:12px;align-items:start;direction:ltr}
.clients-table-wrap,.client-details-panel{direction:rtl;min-width:0}
.clients-table-scroll{width:100%;overflow:auto;border:1px solid var(--ab-line);border-radius:15px;background:rgba(4,4,5,.28)}
.clients-table{width:100%;border-collapse:separate;border-spacing:0;min-width:620px;font-size:12px}
.clients-table th{padding:11px 10px;color:var(--ab-muted);font-size:10px;font-weight:600;white-space:nowrap;text-align:right;border-bottom:1px solid var(--ab-line);background:rgba(255,255,255,.025)}
.clients-table td{padding:10px;border-bottom:1px solid rgba(180,183,191,.1);vertical-align:middle}
.clients-table tbody tr{cursor:pointer;transition:background .15s ease}
.clients-table tbody tr:hover{background:rgba(255,255,255,.035)}
.clients-table tbody tr.selected{background:rgba(220,222,228,.07);box-shadow:inset -2px 0 0 rgba(226,228,233,.65)}
.clients-table tbody tr:last-child td{border-bottom:0}
.clients-table td small{display:block;margin-top:4px;color:var(--ab-muted);font-size:10px;direction:ltr;text-align:right}
.client-table-name{font-weight:700;overflow-wrap:anywhere}
.client-status{display:inline-flex;align-items:center;gap:5px;border:1px solid var(--ab-line);border-radius:999px;padding:4px 8px;font-size:10px;white-space:nowrap}
.client-status:before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.client-status.good{color:#70d6a0;border-color:rgba(112,214,160,.22)}
.client-status.paused{color:#c7a2a2;border-color:rgba(199,162,162,.22)}
.clients-table .actions{display:flex;gap:4px;flex-wrap:nowrap;min-width:max-content}
.clients-table .actions button{min-width:30px;width:30px;height:30px;padding:0!important;display:grid;place-items:center;font-size:11px}
.client-details-panel{border:1px solid var(--ab-line);border-radius:16px;padding:14px;background:linear-gradient(145deg,rgba(20,20,22,.72),rgba(7,7,8,.78));box-shadow:inset 0 1px rgba(255,255,255,.025)}
.client-detail-head{display:flex;align-items:center;gap:9px;min-width:0;padding-bottom:13px;border-bottom:1px solid var(--ab-line)}
.client-detail-head>div:nth-child(2){min-width:0;flex:1;overflow-wrap:anywhere}
.client-detail-avatar{width:40px;height:40px;flex:0 0 40px;border:1px solid var(--ab-line);border-radius:50%;display:grid;place-items:center;background:rgba(255,255,255,.04);font-size:16px;font-weight:700}
.client-detail-list{display:grid;gap:0;margin-top:5px}
.client-detail-list>div{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;padding:10px 0;border-bottom:1px solid rgba(180,183,191,.1);font-size:11px}
.client-detail-list>div span{color:var(--ab-muted);flex:0 0 auto}
.client-detail-list>div b{max-width:65%;text-align:left;overflow-wrap:anywhere}
.client-detail-actions{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px;margin-top:13px}
.client-detail-actions button{min-width:0;padding:9px 7px!important;font-size:11px!important}

#salesBotCard{direction:rtl;text-align:right;min-width:0;overflow:hidden}
#salesBotCard *{box-sizing:border-box;min-width:0}
#salesBotCard .small,#salesBotCard p,#salesBotCard label,#salesBotCard .section-title{overflow-wrap:anywhere;word-break:normal}
.sales-bot-summary{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px;margin:14px 0 20px}
.sales-bot-stat{display:grid;gap:7px;min-width:0;padding:13px;border:1px solid var(--ab-line);border-radius:13px;background:var(--ab-glass)}
.sales-bot-stat strong{font-size:16px;overflow-wrap:anywhere}
.sales-bot-fields .sales-bot-payment-field,.sales-bot-copy-fields .sales-bot-payment-field{grid-column:1/-1}
#salesBotCard .sales-bot-fields input,#salesBotCard .sales-bot-fields textarea,#salesBotCard .sales-bot-copy-fields input,#salesBotCard .sales-bot-copy-fields textarea{width:100%;max-width:100%;min-width:0;min-height:46px;padding:11px 12px;border:1px solid var(--ab-line);border-radius:11px;background:var(--ab-input);color:var(--ab-text);font:inherit;font-size:13px;line-height:1.9;resize:vertical;text-align:right;direction:rtl;unicode-bidi:plaintext}
#salesBotCard .sales-bot-fields textarea,#salesBotCard .sales-bot-copy-fields textarea{min-height:88px}
#salesBotCard input::placeholder,#salesBotCard textarea::placeholder{color:var(--ab-muted);opacity:.85}
#salesBotCard .sales-bot-admin-list{direction:ltr;text-align:left;unicode-bidi:plaintext;font-family:ui-monospace,Consolas,monospace;letter-spacing:.02em}
#salesBotCard .sales-bot-fields .sales-bot-admin-list{direction:ltr;text-align:left;unicode-bidi:plaintext;font-family:ui-monospace,Consolas,monospace;}
#salesBotCard #salesBotToken,#salesBotCard #salesBotCardNumber,#salesBotCard .sales-bot-plan input[type=number]{direction:ltr;text-align:left;unicode-bidi:plaintext;font-variant-numeric:tabular-nums}
#salesBotCard code[dir=ltr]{direction:ltr;unicode-bidi:isolate;display:inline-block;max-width:100%;overflow-wrap:anywhere}
.sales-bot-guide,.sales-bot-panel-section{display:grid;gap:10px;margin:12px 0 18px;padding:14px 15px;border:1px solid var(--ab-line);border-radius:14px;background:var(--ab-glass);line-height:1.9;min-width:0}
.sales-bot-guide p,.sales-bot-panel-section p{margin:0;font-size:13px;line-height:1.95;color:var(--ab-text);text-align:right;overflow-wrap:anywhere}
.sales-bot-steps{display:grid;gap:8px;margin:0;padding:0;list-style:none;counter-reset:bot-step}
.sales-bot-steps li{counter-increment:bot-step;display:grid;gap:4px;min-width:0;padding:10px 12px;border:1px solid var(--ab-line);border-radius:11px;background:var(--ab-glass)}
.sales-bot-steps li b{font-size:13px;color:var(--ab-text)}
.sales-bot-steps li b::before{content:counter(bot-step) " · ";color:var(--ab-accent);font-variant-numeric:tabular-nums}
.sales-bot-details{min-width:0;border:1px solid var(--ab-line);border-radius:11px;background:var(--ab-glass);overflow:hidden}
.sales-bot-details summary{padding:11px 12px;font-size:13px;font-weight:650;color:var(--ab-text);cursor:pointer;list-style:none}
.sales-bot-details summary::-webkit-details-marker{display:none}
.sales-bot-details summary::after{content:"＋";float:left;color:var(--ab-muted)}
.sales-bot-details[open] summary::after{content:"−"}
.sales-bot-details-content{display:grid;gap:8px;padding:0 12px 12px}
.sales-bot-details-content p{padding-top:7px;border-top:1px solid var(--ab-line)}
.sales-bot-guide code{font-size:12px;line-height:1.7}
.sales-bot-role-groups{display:grid;grid-column:1/-1;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin:12px 0}
.sales-bot-role-group{display:grid;gap:8px;min-width:0;padding:12px;border:1px solid var(--ab-line);border-radius:13px;background:var(--ab-glass)}
.sales-bot-owner-group{border-color:var(--ab-accent);border-top:2px solid var(--ab-accent-hi)!important;background:var(--ab-panel);box-shadow:inset 0 2px 0 var(--ab-glow),0 0 0 1px var(--ab-line)}
.sales-bot-role-head{display:grid;gap:3px;min-width:0}
.sales-bot-role-head b{font-size:13px;color:var(--ab-text)}
.sales-bot-role-head span,.sales-bot-inline-help{font-size:12px;line-height:1.8;color:var(--ab-muted);overflow-wrap:anywhere}
.sales-bot-tools{align-items:center;flex-wrap:wrap;margin-top:12px}
.sales-bot-tools button{max-width:100%;white-space:normal}
.sales-bot-plans{display:grid;gap:9px;margin-top:12px;min-width:0}
.sales-bot-plan{display:grid;grid-template-columns:repeat(3,minmax(0,1fr)) auto;gap:8px;align-items:end;padding:12px;border:1px solid var(--ab-line);border-radius:13px;background:var(--ab-glass);min-width:0}
.sales-bot-plan .field{min-width:0}
.sales-bot-plan .field input{width:100%;min-width:0;max-width:100%}
.sales-bot-plan .sales-plan-delete{min-height:40px;padding:8px 10px}
.sales-bot-payments{display:grid;gap:8px;margin-top:12px;min-width:0}
.sales-bot-payment-row{display:grid;grid-template-columns:minmax(0,1fr) auto auto;gap:10px;align-items:center;padding:11px;border:1px solid var(--ab-line);border-radius:12px;background:var(--ab-glass);min-width:0}
.sales-bot-payment-row>*{min-width:0;overflow-wrap:anywhere}
@media(max-width:1000px){.sales-bot-summary{grid-template-columns:repeat(2,minmax(0,1fr))}.sales-bot-plan{grid-template-columns:repeat(2,minmax(0,1fr))}.sales-bot-plan .sales-plan-delete{grid-column:1/-1}}
@media(max-width:600px){.sales-bot-summary{grid-template-columns:repeat(2,minmax(0,1fr))}.sales-bot-role-groups{grid-template-columns:minmax(0,1fr)}.sales-bot-payment-row{grid-template-columns:minmax(0,1fr)}.sales-bot-payment-row .sales-bot-payment-state{grid-column:1}.sales-bot-plan{grid-template-columns:minmax(0,1fr)}.sales-bot-plan .sales-plan-delete{grid-column:1}.sales-bot-tools{align-items:stretch}.sales-bot-tools button{width:100%}.sales-bot-tools #salesBotActionStatus{width:100%;text-align:right}.sales-bot-guide,.sales-bot-panel-section{padding:12px}}


@media(max-width:1150px){.clients-layout{grid-template-columns:minmax(0,1fr)!important}.client-details-panel{grid-row:2!important}.clients-table{min-width:620px}}
@media(max-width:850px){.clients-layout{gap:10px!important}.client-details-panel{padding:12px!important}.clients-table th,.clients-table td{padding:9px 8px!important}.client-detail-actions button{min-height:40px!important}}

.client-pagination{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:10px 2px;color:var(--ab-muted);font-size:10px}
.client-pagination>div{display:flex;align-items:center;gap:7px}
.client-pagination button{min-width:28px;width:28px;height:28px;padding:0!important;display:grid;place-items:center}
.client-pagination button:disabled{opacity:.35;cursor:not-allowed}
@media(max-width:850px){.client-pagination{flex-wrap:wrap}.client-pagination button{min-width:36px;width:36px;height:36px}}

/* Protocol catalog uses the reference's compact management table, not a wall of cards. */
#protocolCatalog.protocol-catalog{display:block!important;grid-template-columns:none!important}
.protocol-table-scroll{width:100%;overflow:auto;border:1px solid var(--ab-line);border-radius:15px;background:rgba(4,4,5,.25)}
.protocol-table{width:100%;min-width:680px;border-collapse:separate;border-spacing:0;font-size:12px}
.protocol-table th{padding:12px 11px;text-align:right;color:var(--ab-muted);font-size:10px;font-weight:600;background:rgba(255,255,255,.025);border-bottom:1px solid var(--ab-line);white-space:nowrap}
.protocol-table td{padding:12px 11px;border-bottom:1px solid rgba(180,183,191,.1);vertical-align:middle}
.protocol-table tbody tr:last-child td{border-bottom:0}
.protocol-table tbody tr:hover{background:rgba(255,255,255,.025)}
.protocol-table td small{display:block;color:var(--ab-muted);font-size:10px;margin-top:4px;overflow-wrap:anywhere}
.protocol-table .experimental-label{color:#c8ac73}
.protocol-table-toggle{display:inline-flex;align-items:center;gap:8px;white-space:nowrap;color:var(--ab-muted);font-size:10px}
.protocol-table-toggle input{accent-color:#aeb8b2;width:15px;height:15px}
@media(max-width:850px){.protocol-table th,.protocol-table td{padding:10px 8px!important}}

/* Native table formatting must override the legacy global table{display:block} rule. */
html body main.app-shell .clients-table,
html body main.app-shell .protocol-table{
 display:table!important;width:100%!important;max-width:none!important;
 overflow:visible!important;border-collapse:separate!important;
}
html body main.app-shell .clients-table-scroll,
html body main.app-shell .protocol-table-scroll{
 display:block!important;width:100%!important;max-width:none!important;
}

/* Reference fidelity: repeat a sparse, irregular starfield across the page instead of a few isolated dots. */
html body main.app-shell>.workspace{
 background-color:transparent!important;
 background-image:
  radial-gradient(1px 1px at 12px 19px,rgba(238,240,245,.24) 98%,transparent),
  radial-gradient(1px 1px at 82px 104px,rgba(238,240,245,.17) 98%,transparent),
  radial-gradient(1.4px 1.4px at 156px 53px,rgba(238,240,245,.2) 98%,transparent),
  radial-gradient(1px 1px at 221px 168px,rgba(238,240,245,.16) 98%,transparent),
  radial-gradient(1px 1px at 279px 77px,rgba(238,240,245,.18) 98%,transparent),
  radial-gradient(1px 1px at 47px 202px,rgba(238,240,245,.13) 98%,transparent),
  radial-gradient(1.5px 1.5px at 197px 232px,rgba(238,240,245,.2) 98%,transparent),
  radial-gradient(ellipse at 16% 28%,rgba(190,194,203,.025),transparent 38%)!important;
 background-size:310px 260px,310px 260px,310px 260px,310px 260px,310px 260px,310px 260px,310px 260px,100% 100%!important;
 background-repeat:repeat,repeat,repeat,repeat,repeat,repeat,repeat,no-repeat!important;
}
@media(min-width:851px) and (max-width:1150px){
 html body main.app-shell>.workspace>.top>.tools{
  flex-wrap:wrap!important;overflow:visible!important;overflow-x:visible!important;
  white-space:normal!important;align-content:center!important;row-gap:7px!important;
 }
 html body main.app-shell>.workspace>.top>.tools>*{flex:0 1 auto!important;max-width:100%!important}
 html body main.app-shell>.workspace>.top>.tools>.top-tools-search{flex:1 1 150px!important;min-width:140px!important}
 html body main.app-shell>.workspace>.top>.tools>#abyssThemeDock{max-width:100%!important}
}
@media(max-width:850px){
 html body main.app-shell>.workspace{
  background-size:240px 220px,240px 220px,240px 220px,240px 220px,240px 220px,240px 220px,240px 220px,100% 100%!important;
 }
}
/* Match the login reference's denser star field while keeping the central eclipse understated. */
html body:has(.login-layout) .login-layout:after{
 content:"";position:fixed;inset:0;z-index:1;pointer-events:none;opacity:.58;
 background-image:
  radial-gradient(1px 1px at 18px 27px,rgba(245,246,249,.55) 98%,transparent),
  radial-gradient(1px 1px at 93px 119px,rgba(245,246,249,.3) 98%,transparent),
  radial-gradient(1.5px 1.5px at 177px 68px,rgba(245,246,249,.38) 98%,transparent),
  radial-gradient(1px 1px at 244px 189px,rgba(245,246,249,.32) 98%,transparent),
  radial-gradient(1px 1px at 286px 34px,rgba(245,246,249,.35) 98%,transparent),
  radial-gradient(1px 1px at 56px 214px,rgba(245,246,249,.24) 98%,transparent);
 background-size:320px 250px!important;background-repeat:repeat!important;
}
html body:has(.login-layout) .login-layout>.card{z-index:2!important}

/* Tablet header fit: compact controls so the theme selector does not fall onto an isolated row. */
@media(min-width:851px) and (max-width:1150px){
 html body main.app-shell>.workspace>.top>.tools{gap:5px!important;row-gap:5px!important}
 html body main.app-shell>.workspace>.top>.tools>*{font-size:10px!important;padding:5px 6px!important;min-height:30px!important;line-height:1.2!important}
 html body main.app-shell>.workspace>.top>.tools>.top-tools-search{flex:1 1 120px!important;width:120px!important;min-width:110px!important}
 html body main.app-shell>.workspace>.top>.tools>#abyssThemeDock{flex:0 0 auto!important;width:165px!important;max-width:165px!important;min-width:0!important;gap:3px!important;padding:4px 5px!important}
 html body main.app-shell>.workspace>.top>.tools>#abyssThemeDock select{width:116px!important;max-width:116px!important;min-width:0!important;font-size:10px!important;padding:4px!important}
}
@media(min-width:851px){
 html body:has(.login-layout) .login-visual .visual-orbit{width:min(20vw,260px)!important}
}

/* Keep live dashboard status available to assistive technology and the health checks without changing the reference card composition. */
html body main.app-shell>.workspace>#dashboardQuickCard .dashboard-status-sr-only{
 position:absolute!important;width:1px!important;height:1px!important;padding:0!important;margin:-1px!important;
 overflow:hidden!important;clip:rect(0,0,0,0)!important;clip-path:inset(50%)!important;
 white-space:nowrap!important;border:0!important;opacity:0!important;pointer-events:none!important;
}

/* Desktop rail proportion from the supplied reference panels. */
@media(min-width:1151px){
 html body main.app-shell{grid-template-columns:220px minmax(0,1fr)!important}
 html body main.app-shell>aside.sidebar{width:220px!important;padding:16px 10px!important}
 html body main.app-shell>.workspace{min-width:0!important}
}

/* Keep all four reference-style activity rows visible without an inner scrollbar on desktop. */
@media(min-width:1151px){
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList{max-height:220px!important;overflow-y:visible!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event{
  gap:2px!important;padding:6px 9px!important;margin:4px 0 0!important;border-radius:10px!important;
 }
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .event-message{font-size:11px!important;line-height:1.3!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .event-meta{font-size:9px!important;line-height:1.2!important}
}
/* Compact resource chips preserve the reference dashboard's low-profile chart card. */
html body main.app-shell>.workspace>#dashboardUsageCard>.stats{
 display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))!important;
 gap:6px!important;margin:9px 0 7px!important;
}
html body main.app-shell>.workspace>#dashboardUsageCard>.stats>.card{
 display:flex!important;align-items:center!important;justify-content:space-between!important;
 gap:6px!important;min-width:0!important;min-height:0!important;height:auto!important;
 padding:7px 9px!important;border-radius:10px!important;
}
html body main.app-shell>.workspace>#dashboardUsageCard>.stats>.card>span{
 font-size:10px!important;line-height:1.2!important;
}
html body main.app-shell>.workspace>#dashboardUsageCard>.stats>.card>.num{
 font-size:14px!important;line-height:1.2!important;margin:0!important;
}
html body main.app-shell>.workspace>#dashboardUsageCard>#usageSparkline{
 display:block!important;width:100%!important;height:112px!important;max-height:112px!important;
}
html body main.app-shell>.workspace>#dashboardUsageCard>#chartNote{
 font-size:9px!important;line-height:1.3!important;margin-top:3px!important;
}

/* Account identity remains visible at the foot of the navigation rail, as in the mobile reference. */
html body main.app-shell>aside.sidebar>.sidebar-account-badge{
 display:flex!important;align-items:center!important;gap:10px!important;
 flex:0 0 auto!important;min-width:0!important;margin:12px 0 0!important;
 padding:10px 11px!important;border-top:1px solid var(--ab-line)!important;
 border-bottom:1px solid var(--ab-line)!important;background:rgba(255,255,255,.018)!important;
 border-radius:10px!important;
}
html body main.app-shell>aside.sidebar>.sidebar-account-badge .sidebar-account-avatar{
 display:grid!important;place-items:center!important;flex:0 0 30px!important;
 width:30px!important;height:30px!important;border:1px solid var(--ab-line)!important;
 border-radius:50%!important;background:rgba(255,255,255,.035)!important;font-size:14px!important;
}
html body main.app-shell>aside.sidebar>.sidebar-account-badge b,
html body main.app-shell>aside.sidebar>.sidebar-account-badge small{
 display:block!important;overflow:hidden!important;text-overflow:ellipsis!important;white-space:nowrap!important;
}
html body main.app-shell>aside.sidebar>.sidebar-account-badge b{font-size:11px!important;font-weight:600!important}
html body main.app-shell>aside.sidebar>.sidebar-account-badge small{margin-top:3px!important;color:var(--ab-muted)!important;font-size:10px!important}

/* Reference-style segmented creation flow; all existing form IDs and API payloads remain intact. */
html body #createServiceCard .creation-tabs{display:flex!important;align-items:center!important;gap:7px!important;flex-wrap:wrap!important;margin:18px 0 14px!important;padding:5px!important;border:1px solid var(--ab-line)!important;border-radius:12px!important;background:rgba(255,255,255,.018)!important}
html body #createServiceCard .creation-tab{flex:1 1 110px!important;min-height:38px!important;padding:8px 14px!important;border:1px solid transparent!important;border-radius:8px!important;background:transparent!important;color:var(--ab-muted)!important;font-size:12px!important;transition:background .18s ease,border-color .18s ease,color .18s ease!important}
html body #createServiceCard .creation-tab:hover{border-color:var(--ab-line)!important;color:var(--ab-text)!important}
html body #createServiceCard .creation-tab.is-active{border-color:rgba(220,228,232,.22)!important;background:linear-gradient(180deg,rgba(255,255,255,.09),rgba(255,255,255,.035))!important;color:var(--ab-text)!important;box-shadow:inset 0 1px rgba(255,255,255,.07),0 5px 18px rgba(0,0,0,.16)!important}
html body #createServiceCard .creation-tab-panel{min-height:170px!important;padding:8px 2px 14px!important}
html body #createServiceCard .creation-tab-panel[hidden]{display:none!important}
html body #createServiceCard .creation-fields-general,html body #createServiceCard .creation-fields-limits{grid-template-columns:repeat(2,minmax(0,1fr))!important}
html body #createServiceCard .creation-hint{margin:12px 2px 0!important;line-height:1.9!important}
html body #createServiceCard .creation-panel-title{margin:4px 0 12px!important}
html body #createServiceCard .creation-submit-row{align-items:center!important;margin-top:10px!important;padding-top:14px!important;border-top:1px solid var(--ab-line)!important;gap:12px!important}
html body #createServiceCard .creation-submit-row .small{max-width:68ch!important}
html body #createServiceCard .profile-grid{grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:9px!important}
html body #createServiceCard .profile-setting{min-height:58px!important;padding:12px!important;border-color:var(--ab-line)!important;border-radius:12px!important;background:linear-gradient(145deg,rgba(255,255,255,.035),rgba(255,255,255,.012))!important}
html body #createServiceCard .profile-setting:has(input:checked){border-color:rgba(220,228,232,.32)!important;background:linear-gradient(145deg,rgba(255,255,255,.075),rgba(255,255,255,.02))!important}
@media(max-width:850px){html body #createServiceCard .profile-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}}
@media(max-width:560px){html body #createServiceCard .creation-tabs{gap:4px!important}html body #createServiceCard .creation-tab{flex-basis:calc(50% - 4px)!important}html body #createServiceCard .creation-fields-general,html body #createServiceCard .creation-fields-limits{grid-template-columns:minmax(0,1fr)!important}html body #createServiceCard .profile-grid{grid-template-columns:minmax(0,1fr)!important}html body #createServiceCard .creation-submit-row{align-items:stretch!important;flex-direction:column!important}html body #createServiceCard .creation-submit-row button{width:100%!important}}
/* Restore the reference eclipse/radial-ray mark; keep the starfield quiet and monochrome. */
html body:has(.login-layout) .login-visual .visual-orbit{
 opacity:.31!important;border-color:rgba(205,208,215,.22)!important;
 background-image:radial-gradient(circle at 50% 50%,#020202 0 11.5%,rgba(3,3,4,.96) 12% 13.5%,transparent 14.2%),repeating-conic-gradient(from 0deg,rgba(205,208,215,.28) 0deg .38deg,transparent .42deg 2.4deg)!important;
 background-size:100% 100%!important;
 box-shadow:0 0 76px rgba(190,193,200,.045),inset 0 0 35px rgba(190,193,200,.035)!important;
}
html body:has(.login-layout) .login-visual .visual-orbit:before{border-color:rgba(215,217,223,.24)!important}
html body:has(.login-layout) .login-visual .visual-orbit:after{border-color:rgba(226,228,232,.32)!important}
@media(max-width:700px){html body:has(.login-layout) .login-visual .visual-orbit{opacity:.22!important}}
/* Compact the sign-in panel to the proportions of the approved reference. */
html body .login-layout>.card{padding:28px 30px!important;border-radius:22px!important}
html body .login-layout>.card h1{font-size:clamp(24px,2.1vw,27px)!important;line-height:1.42!important;margin:0 0 7px!important}
html body .login-layout>.card p{font-size:12px!important;line-height:1.8!important;margin:0!important}
html body .login-layout>.card form{margin-top:15px!important}
html body .login-layout>.card input{min-height:39px!important;padding-block:8px!important}
html body .login-layout>.card form>button:not(.login-password-toggle){min-height:40px!important;padding-block:8px!important}
html body .login-layout>.card .login-password-toggle{width:30px!important;min-width:30px!important;height:30px!important;min-height:30px!important;padding:0!important;border:0!important;border-radius:50%!important;box-shadow:none!important}
/* Align the eclipse and wordmark above the form, matching the supplied login composition. */
html body:has(.login-layout) .login-visual .visual-orbit{top:4%!important;left:7%!important;width:min(20vw,180px)!important;opacity:.38!important}
html body:has(.login-layout) .login-visual .visual-eyebrow{top:calc(4% + min(20vw,180px) + 8px)!important;left:7%!important;width:min(20vw,280px)!important;font-size:21px!important}
html body:has(.login-layout) .login-visual h2{top:calc(4% + min(20vw,180px) + 39px)!important;left:7%!important;width:min(20vw,280px)!important}
/* Four-column profile choices mirror the compact protocol matrix in the reference. */
@media(min-width:1151px){html body main.app-shell>.workspace>#createServiceCard #clientProfileChoices.profile-grid{grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:9px!important}}
/* Reference bandwidth-history controls and chart axis. */
html body main.app-shell>.workspace>#dashboardUsageCard .usage-chart-head{display:flex!important;align-items:flex-start!important;justify-content:space-between!important;gap:10px!important;flex-wrap:wrap!important;margin-bottom:9px!important}
html body main.app-shell>.workspace>#dashboardUsageCard .usage-range-tabs{display:flex!important;align-items:center!important;gap:5px!important;flex:0 0 auto!important}
html body main.app-shell>.workspace>#dashboardUsageCard .usage-range-tabs button{min-height:30px!important;height:30px!important;min-width:42px!important;padding:4px 10px!important;border:1px solid var(--ab-line)!important;border-radius:9px!important;background:rgba(255,255,255,.018)!important;color:var(--ab-muted)!important;font-size:10px!important;line-height:1!important;box-shadow:inset 0 1px 0 rgba(255,255,255,.025)!important}
html body main.app-shell>.workspace>#dashboardUsageCard .usage-range-tabs button.is-active{border-color:rgba(220,225,232,.34)!important;background:linear-gradient(145deg,rgba(255,255,255,.13),rgba(255,255,255,.045))!important;color:var(--ab-text)!important;box-shadow:inset 0 1px 0 rgba(255,255,255,.07),0 3px 10px rgba(0,0,0,.12)!important}
html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{height:108px!important;max-height:108px!important;margin-top:6px!important}

/* Desktop reference correction: keep dashboard chart headings left and ranges in visual order. */
@media(min-width:851px){
 html body main.app-shell>.workspace>#dashboardUsageCard .usage-chart-head{direction:ltr!important}
 html body main.app-shell>.workspace>#dashboardUsageCard .usage-chart-head>div:first-child{direction:rtl!important;text-align:right!important}
 html body main.app-shell>.workspace>#dashboardUsageCard .usage-range-tabs{direction:ltr!important}
}

@media(max-width:560px){html body main.app-shell>.workspace>#dashboardUsageCard .usage-chart-head{align-items:stretch!important}html body main.app-shell>.workspace>#dashboardUsageCard .usage-range-tabs{justify-content:flex-start!important}html body main.app-shell>.workspace>#dashboardUsageCard .usage-range-tabs button{flex:1!important}}




@media(max-width:700px){
 html body .login-layout>.card{padding:22px 18px!important;border-radius:20px!important}
 html body .login-layout>.card h1{font-size:23px!important}
 html body .login-layout>.card input{min-height:42px!important}
}


/* Metric cards borrow the reference's compact, embossed icon medallions without inventing metrics. */
html body main.app-shell>.workspace>#overviewStats>.card{
 position:relative!important;isolation:isolate!important;padding-left:64px!important;
 overflow:hidden!important;min-width:0!important;
 background:linear-gradient(145deg,rgba(255,255,255,.055),rgba(255,255,255,.012))!important;
 box-shadow:inset 0 1px 0 rgba(255,255,255,.035),0 8px 22px rgba(0,0,0,.16)!important;
}
html body main.app-shell>.workspace>#overviewStats>.card:before{
 content:"";position:absolute!important;left:17px!important;top:50%!important;transform:translateY(-50%)!important;
 width:36px!important;height:36px!important;box-sizing:border-box!important;border-radius:50%!important;
 border:1px solid rgba(214,222,232,.19)!important;
 background-color:rgba(255,255,255,.025)!important;
 background-repeat:no-repeat!important;background-position:center!important;background-size:19px 19px!important;
 box-shadow:inset 0 1px 3px rgba(255,255,255,.045),0 3px 9px rgba(0,0,0,.18)!important;
 pointer-events:none!important;
}
html body main.app-shell>.workspace>#overviewStats>.card:nth-child(1):before{
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23d5d9df' stroke-width='1.5' stroke-linecap='round' stroke-linejoin='round'%3E%3Ccircle cx='12' cy='8' r='3.5'/%3E%3Cpath d='M5 20c.8-3.3 3.1-5 7-5s6.2 1.7 7 5'/%3E%3C/svg%3E")!important;
}
html body main.app-shell>.workspace>#overviewStats>.card:nth-child(2):before{
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23d5d9df' stroke-width='1.5' stroke-linecap='round' stroke-linejoin='round'%3E%3Ccircle cx='9' cy='8' r='3'/%3E%3Cpath d='M3 20c.5-3.2 2.5-5 6-5 2.1 0 3.7.7 4.7 2'/%3E%3Cpath d='m15 18 2 2 4-5'/%3E%3C/svg%3E")!important;
}
html body main.app-shell>.workspace>#overviewStats>.card:nth-child(3):before{
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23d5d9df' stroke-width='1.5' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='4' y='4' width='16' height='6' rx='2'/%3E%3Crect x='4' y='14' width='16' height='6' rx='2'/%3E%3Cpath d='M8 7h.01M8 17h.01M12 7h4M12 17h4'/%3E%3C/svg%3E")!important;
}
html body main.app-shell>.workspace>#overviewStats>.card:nth-child(4):before{
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23d5d9df' stroke-width='1.5' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M12 3C9 7 5 11 5 15a7 7 0 0 0 14 0c0-4-4-8-7-12Z'/%3E%3Cpath d='M9 16a3 3 0 0 0 3 3'/%3E%3C/svg%3E")!important;
}
@media(max-width:1150px){
 html body main.app-shell>.workspace>#overviewStats>.card{padding-left:58px!important}
 html body main.app-shell>.workspace>#overviewStats>.card:before{left:12px!important;width:32px!important;height:32px!important;background-size:17px 17px!important}
}
@media(max-width:560px){
 html body main.app-shell>.workspace>#overviewStats>.card{padding:14px 10px 14px 48px!important}
 html body main.app-shell>.workspace>#overviewStats>.card:before{left:9px!important;width:28px!important;height:28px!important;background-size:15px 15px!important}
}

/* Desktop login visual scale and spacing: align the eclipse/wordmark as one left-column brand block. */
@media(min-width:851px){
 html body:has(.login-layout) .login-visual .visual-orbit{
  top:10%!important;left:50%!important;transform:translateX(-50%)!important;
  width:min(43vw,320px)!important;max-width:320px!important;opacity:.84!important;
 }
 html body:has(.login-layout) .login-visual .visual-eyebrow{
  display:block!important;position:absolute!important;z-index:2!important;
  top:calc(10% + min(43vw,320px) + 10px)!important;left:50%!important;
  transform:translateX(-50%)!important;width:min(43vw,520px)!important;
  text-align:center!important;font-size:23px!important;letter-spacing:.24em!important;
 }
 html body:has(.login-layout) .login-visual h2{
  display:block!important;position:absolute!important;z-index:2!important;
  top:calc(10% + min(43vw,320px) + 43px)!important;left:50%!important;
  transform:translateX(-50%)!important;width:min(43vw,520px)!important;
  text-align:center!important;font-size:11px!important;letter-spacing:.32em!important;
 }
 html body:has(.login-layout) .login-layout>.card{
  width:min(100%,520px)!important;max-width:520px!important;
  padding:40px 38px!important;
 }
 html body:has(.login-layout) .login-layout>.card h1{font-size:31px!important;line-height:1.42!important}
 html body:has(.login-layout) .login-layout>.card form{margin-top:19px!important}
 html body:has(.login-layout) .login-layout>.card input{min-height:45px!important}
 html body:has(.login-layout) .login-layout>.card form>button:not(.login-password-toggle){min-height:44px!important}
}




/* Prevent the desktop activity feed from cutting off its last visible event. */
@media(min-width:1151px){
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList{
  max-height:none!important;height:auto!important;overflow:visible!important
 }
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event{
  padding:8px 10px!important;margin-top:6px!important
 }
}



/* Restore the reference's stacked metric label/value while keeping compact card height. */
@media(min-width:851px){
 html body main.app-shell>.workspace>#overviewStats>.card{
  display:flex!important;flex-direction:column!important;align-items:flex-start!important;
  justify-content:center!important;gap:2px!important;padding:8px 12px 8px 48px!important;
  text-align:right!important
 }
 html body main.app-shell>.workspace>#overviewStats>.card>span{
  display:block!important;font-size:11px!important;line-height:1.15!important;white-space:nowrap!important
 }
 html body main.app-shell>.workspace>#overviewStats>.card>.num{
  display:block!important;font-size:21px!important;line-height:1.1!important
 }
 html body main.app-shell>.workspace>#overviewStats>.card .small{display:none!important}
}
/* Reference-proportion correction: compact metrics and keep the chart/status row dense. */
@media(min-width:851px){
 html body main.app-shell>.workspace>#overviewStats>.card{
  height:64px!important;min-height:64px!important;max-height:64px!important;
  padding:8px 12px!important;display:flex!important;align-items:center!important
 }
 html body main.app-shell>.workspace>#dashboardUsageCard{
  padding:13px!important;min-height:0!important
 }
 html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{
  height:105px!important;max-height:105px!important
 }
 html body main.app-shell>.workspace>#panelHealthCard,
 html body main.app-shell>.workspace>#dashboardQuickCard{
  padding:13px!important;min-height:0!important
 }
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event{
  min-height:0!important;padding:7px 9px!important;margin-top:5px!important
 }
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event *{
  line-height:1.3!important
 }
}
@media(min-width:851px) and (max-height:800px){
 html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{height:92px!important;max-height:92px!important}
}
/* Final desktop reference pass: compact dashboard rhythm and tighter top offset. */
@media(min-width:851px){
 html body main.app-shell>.workspace{padding-top:56px!important}
 html body main.app-shell>.workspace>#overviewStats{gap:9px!important;margin-bottom:10px!important}
 html body main.app-shell>.workspace>#overviewStats>.card{
  min-height:64px!important;padding-top:10px!important;padding-bottom:10px!important;
  border-radius:13px!important
 }
 html body main.app-shell>.workspace>#overviewStats>.card .num{font-size:23px!important;line-height:1.15!important}
 html body main.app-shell>.workspace>#overviewStats>.card>span{font-size:11px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard{padding:16px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{height:142px!important;max-height:142px!important}
 html body main.app-shell>.workspace>#panelHealthCard,
 html body main.app-shell>.workspace>#dashboardQuickCard{padding:16px!important}
 html body main.app-shell>.workspace>#panelHealthCard .dashboard-component-list{gap:7px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event{padding:9px 11px!important;margin-top:7px!important}
}
@media(min-width:851px) and (max-height:800px){
 html body main.app-shell>.workspace{padding-top:48px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{height:118px!important;max-height:118px!important}
}


/* Match the reference dashboard chart and preserve all four status/activity rows without clipping. */
@media(min-width:851px){
 html body main.app-shell>.workspace>#dashboardUsageCard>.stats{display:none!important}
 html body main.app-shell>.workspace>#dashboardUsageCard{height:220px!important;min-height:220px!important;max-height:220px!important;padding:12px 13px!important;overflow:hidden!important}
 html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{height:108px!important;max-height:108px!important;margin-top:6px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard #chartLegend{margin-top:3px!important}
 html body main.app-shell>.workspace>#panelHealthCard{height:auto!important;min-height:220px!important;max-height:none!important;overflow:visible!important;padding:12px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard{height:auto!important;min-height:220px!important;max-height:none!important;overflow:visible!important;padding:12px!important}
 html body main.app-shell>.workspace>#panelHealthCard .dashboard-component-list{gap:4px!important}
 html body main.app-shell>.workspace>#panelHealthCard .dashboard-component-list>*{padding-top:5px!important;padding-bottom:5px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event{padding:5px 8px!important;margin-top:4px!important;min-height:0!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event *{line-height:1.2!important}
}
@media(min-width:851px) and (max-height:800px){
 html body main.app-shell>.workspace>#dashboardUsageCard{height:205px!important;min-height:205px!important;max-height:205px!important}
 html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{height:123px!important;max-height:123px!important}
}

/* Final desktop dashboard alignment: keep the recent-activity card level with its neighbors without hiding any of its four entries. */
@media(min-width:851px){
 html body main.app-shell>.workspace>#dashboardQuickCard{height:220px!important;min-height:220px!important;max-height:220px!important;overflow:hidden!important;padding:12px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList{gap:2px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event{padding:3px 7px!important;margin-top:2px!important;min-height:0!important;height:auto!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event *{font-size:9px!important;line-height:1.08!important}
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event strong,
 html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList .report-event b{font-size:10px!important;line-height:1.1!important}
}

/* Hide the resource summary chips inside the usage chart on every viewport; the chart itself remains visible. */
html body main.app-shell>.workspace>#dashboardUsageCard .stats{display:none!important}
html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{margin-top:12px!important}
html body main.app-shell>.workspace>#dashboardUsageCard #chartNote{margin-top:6px!important}
 @media(min-width:561px){html body main.app-shell>.workspace>#dashboardUsageCard #usageSparkline{height:72px!important;max-height:72px!important;margin-top:0!important}html body main.app-shell>.workspace>#dashboardUsageCard #chartLegend{margin-top:0!important}}
/* Reference match pass: tighten the header-to-metrics gap and deepen the raised black-glass finish. */
@media(min-width:851px){
 html body main.app-shell>.workspace{padding-top:34px!important}
 html body main.app-shell>.workspace>#overviewStats{margin-top:0!important;margin-bottom:10px!important}
 html body main.app-shell>.workspace>#overviewStats>.card{
  background:linear-gradient(145deg,rgba(255,255,255,.052),rgba(255,255,255,.012) 54%,rgba(0,0,0,.18))!important;
  border-color:rgba(210,214,222,.14)!important;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.055),inset 0 -1px 0 rgba(0,0,0,.55),0 9px 24px rgba(0,0,0,.24)!important;
 }
 html body main.app-shell>.workspace>#dashboardUsageCard,
 html body main.app-shell>.workspace>#panelHealthCard,
 html body main.app-shell>.workspace>#dashboardQuickCard{
  background:linear-gradient(145deg,rgba(20,20,22,.96),rgba(9,9,10,.985) 72%)!important;
  border-color:rgba(205,209,218,.15)!important;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.045),inset 0 -1px 0 rgba(0,0,0,.65),0 12px 28px rgba(0,0,0,.2)!important;
 }
}
@media(min-width:851px) and (max-height:800px){html body main.app-shell>.workspace{padding-top:30px!important}}
@media(max-width:850px){
 html body main.app-shell>.workspace>#overviewStats>.card,
 html body main.app-shell>.workspace>#dashboardUsageCard,
 html body main.app-shell>.workspace>#panelHealthCard,
 html body main.app-shell>.workspace>#dashboardQuickCard{
  border-color:rgba(205,209,218,.15)!important;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.04),0 8px 20px rgba(0,0,0,.18)!important;
 }
}
/* Reference user table: keep the detail inspector beside the table on wide desktops; stack on tablet and mobile. */
@media(min-width:1151px){
 html body main.app-shell>.workspace .clients-layout{
  display:grid!important;
  grid-template-columns:minmax(0,1.35fr) minmax(250px,.8fr)!important;
  align-items:start!important;
  gap:12px!important;
 }
 html body main.app-shell>.workspace .clients-layout>.clients-table-wrap,
 html body main.app-shell>.workspace .clients-layout>#clients,
 html body main.app-shell>.workspace .clients-layout>.client-details-panel,
 html body main.app-shell>.workspace .clients-layout>#clientDetailsPanel{
  grid-column:auto!important;
  width:100%!important;
  min-width:0!important;
  max-width:none!important;
 }
 html body main.app-shell>.workspace .clients-layout>#clientDetailsPanel{margin-top:12px!important}
 html body main.app-shell>.workspace .clients-layout .clients-table-scroll{
  width:100%!important;
  max-width:none!important;
 }
 html body main.app-shell>.workspace .clients-layout .clients-table{
  width:100%!important;
  min-width:620px!important;
 }
}html body main.app-shell>.workspace>#dashboardQuickCard .quick-detail-copy{display:grid!important;grid-template-columns:minmax(0,1fr)!important;gap:2px!important;min-width:0!important;flex:1 1 auto!important;text-align:right!important}
html body main.app-shell>.workspace>#dashboardQuickCard #recentActivityList[hidden]{display:none!important}
html body main.app-shell>.workspace>#dashboardQuickCard .quick-detail-meta{display:block!important;min-width:0!important;color:var(--ab-muted)!important;font-size:9px!important;line-height:1.35!important;overflow-wrap:anywhere!important}

/* Desktop proportions from the reference dashboard: wide chart with balanced side panels. */
@media(min-width:1151px){
 html body main.app-shell>.workspace>#dashboardQuickCard:not(.nav-hidden){grid-column:1 / span 3!important;grid-row:3!important}
 html body main.app-shell>.workspace>#panelHealthCard:not(.nav-hidden){grid-column:4 / span 3!important;grid-row:3!important}
 html body main.app-shell>.workspace>#dashboardUsageCard:not(.nav-hidden){grid-column:7 / span 6!important;grid-row:3!important}
}

/* Screenshot-driven finish: neutral reference tones, compact navigation, and report-first information hierarchy. */
.sidebar{width:206px!important;padding:16px 10px 20px!important;background:linear-gradient(180deg,rgba(8,8,9,.98),rgba(3,3,4,.99))!important}
.workspace{max-width:calc(100% - 206px)!important}
.side-brand{padding:8px 9px 17px!important;color:var(--ab-text)!important;letter-spacing:.11em!important}
.side-caption{padding:9px 8px 5px!important;color:rgba(220,220,225,.48)!important}
.side-nav{gap:3px!important}
.nav-item{min-height:36px!important;padding:8px 9px!important;gap:9px!important;border-radius:10px!important;font-size:12px!important;line-height:1.45!important;color:#b6b6bc!important}
.nav-icon{width:22px!important;flex:0 0 22px!important}
.nav-item:hover,.nav-item.active{background:linear-gradient(145deg,rgba(185,187,194,.12),rgba(27,27,29,.88))!important;border-color:rgba(190,192,198,.2)!important;color:#ececef!important;box-shadow:inset 0 1px rgba(255,255,255,.045),0 5px 16px rgba(0,0,0,.22)!important}
.workspace .reference-page-head{align-items:center!important}
.workspace .reference-page-head .section-title{margin-bottom:4px!important}

/* Reports put the event log first, as in the visual reference, and use a dense table instead of tall cards. */
#reportsPage .report-summary{padding:11px 14px!important;margin-bottom:12px!important}
#reportsPage .report-events{display:block!important;width:100%!important;min-width:0!important;margin-top:8px!important}
#reportsPage .report-event-table-wrap{width:100%;max-width:100%;overflow-x:auto;border:1px solid var(--ab-line);border-radius:13px;background:var(--ab-panel);box-shadow:inset 0 1px rgba(255,255,255,.025)}
#reportsPage .report-event-table{width:100%;min-width:0;border-collapse:collapse;table-layout:fixed;direction:rtl}
#reportsPage .report-event-table th,#reportsPage .report-event-table td{padding:10px 13px;border-bottom:1px solid rgba(185,187,194,.09);text-align:right;vertical-align:top;line-height:1.65;overflow-wrap:anywhere;word-break:normal}
#reportsPage .report-event-table th{font-size:10px;font-weight:750;color:var(--ab-muted);background:rgba(255,255,255,.025)}
#reportsPage .report-event-table tr:last-child td{border-bottom:0}
#reportsPage .report-event-table tbody tr:hover{background:rgba(205,207,212,.025)}
#reportsPage .report-event-table th:first-child{width:52%}
#reportsPage .report-event-table th:nth-child(2){width:14%}
#reportsPage .report-event-table th:nth-child(3){width:34%}
#reportsPage .report-event-table td.event-meta{direction:ltr;text-align:left;font-size:10px;color:var(--ab-muted);font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
#reportsPage .event-level{display:inline-flex;align-items:center;justify-content:center;max-width:100%;padding:3px 7px;border:1px solid var(--ab-line);border-radius:7px;background:rgba(255,255,255,.025);font-size:10px;line-height:1.4;overflow-wrap:anywhere}
#reportsPage .report-profiles{grid-template-columns:minmax(0,1fr)!important;gap:6px!important;margin-top:8px!important}
#reportsPage .report-profiles .report-state{display:grid!important;grid-template-columns:minmax(130px,1.15fr) minmax(90px,.8fr) minmax(145px,1fr) minmax(180px,2fr)!important;align-items:center!important;gap:6px 12px!important;padding:9px 12px!important;border-radius:10px!important;box-shadow:none!important;background:rgba(15,15,16,.68)!important}
#reportsPage .report-profiles .state-title{min-width:0!important;gap:8px!important;font-size:12px!important}
#reportsPage .report-profiles .report-state strong{margin:0!important;font-size:12px!important;line-height:1.5!important}
#reportsPage .report-profiles .report-state .small{min-width:0!important;font-size:10px!important;line-height:1.55!important;overflow-wrap:anywhere!important}
#reportsPage .report-profiles .report-state .small:last-child{margin-top:0!important}
#reportsPage .report-issues{gap:6px!important;margin:8px 0 16px!important}
#reportsPage .report-issue{padding:8px 11px!important;border-radius:9px!important;font-size:11px!important;line-height:1.65!important}

/* The Settings screen exposes existing companion sections as compact tabs, without duplicating their logic. */
#settingsCard .settings-tabs{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:14px 0 16px;padding:5px;border:1px solid var(--ab-line);border-radius:13px;background:rgba(5,5,6,.72)}
#settingsCard .settings-tab{flex:0 0 auto;width:auto!important;min-width:82px;min-height:34px;padding:7px 12px!important;border:1px solid transparent;border-radius:9px;background:transparent;color:var(--ab-muted);font-size:11px;line-height:1.4;box-shadow:none!important}
#settingsCard .settings-tab:hover,#settingsCard .settings-tab.active{border-color:rgba(190,192,198,.17);background:linear-gradient(145deg,rgba(185,187,194,.12),rgba(35,35,37,.72));color:var(--ab-text);box-shadow:inset 0 1px rgba(255,255,255,.035)!important}
#settingsCard .profile-grid{grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:8px!important}
#settingsCard .profile-setting{min-width:0!important;min-height:40px!important;padding:9px 11px!important;border-radius:11px!important;background:var(--ab-panel)!important;box-shadow:inset 0 1px rgba(255,255,255,.025)!important}
#settingsCard .profile-setting span{min-width:0!important;font-size:11px!important;line-height:1.5!important;overflow-wrap:anywhere!important}

/* Preserve real server diagnostics while keeping the information grid aligned and compact. */
#serversPage .server-identity{margin:11px 0!important;padding:13px 16px!important;border-radius:14px!important}
#serversPage .server-table-wrap{max-width:100%!important;overflow-x:auto!important}
#serversPage .server-state{min-height:112px!important;padding:13px 14px!important}
#serversPage .server-state strong{font-size:16px!important;line-height:1.5!important}
#serversPage .server-state .small{font-size:11px!important;line-height:1.6!important}

@media(max-width:980px){
  #reportsPage .report-profiles .report-state{grid-template-columns:minmax(120px,1fr) minmax(90px,.8fr)!important}
  #reportsPage .report-profiles .report-state .small{grid-column:1/-1!important}
  #settingsCard .profile-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}
}
@media(max-width:850px){
  .sidebar{width:min(290px,84vw)!important;padding:16px 10px 20px!important}
  .workspace{max-width:100%!important;width:100%!important}
  #settingsCard .settings-tabs{gap:5px!important}
  #settingsCard .settings-tab{min-width:0!important;flex:1 1 calc(33.333% - 5px)!important;padding:7px 6px!important}
  #reportsPage .report-event-table th,#reportsPage .report-event-table td{padding:8px 7px!important;font-size:10px!important}
  #reportsPage .report-profiles .report-state{grid-template-columns:minmax(0,1fr) auto!important;gap:5px 8px!important}
  #reportsPage .report-profiles .state-title{grid-column:1/-1!important}
  #reportsPage .report-profiles .report-state strong,#reportsPage .report-profiles .report-state .small{grid-column:1/-1!important}
  #settingsCard .profile-grid{grid-template-columns:minmax(0,1fr)!important}
}
@media(prefers-reduced-motion:reduce){
  #reportsPage .report-event-table tbody tr{transition:none!important}
}

/* Final rendered-output fixes verified from the fresh screenshots. */
html body main.app-shell .workspace #reportsPage .report-event-table{display:table!important;width:100%!important;max-width:none!important;min-width:100%!important;overflow:visible!important;border-collapse:collapse!important}
#reportsPage .report-event-table-wrap{display:block!important;width:100%!important;max-width:100%!important}
.workspace .stats .num{direction:ltr!important;unicode-bidi:isolate!important}
@media(max-width:700px){
 html body main.app-shell .workspace #createServiceCard #clientProfileChoices .profile-setting{gap:5px!important;padding:7px 6px!important}
 html body main.app-shell .workspace #createServiceCard #clientProfileChoices .profile-setting input{width:15px!important;height:15px!important;flex:0 0 15px!important}
 html body main.app-shell .workspace #createServiceCard #clientProfileChoices .profile-setting span:not(.help-dot){flex:1 1 auto!important;min-width:0!important;font-size:10px!important;line-height:1.35!important;overflow-wrap:normal!important;word-break:normal!important}
 html body main.app-shell .workspace #createServiceCard #clientProfileChoices .profile-setting .help-dot{flex:0 0 15px!important;width:15px!important;height:15px!important;min-width:15px!important;padding:0!important;font-size:9px!important}
}

/* Login artwork is the supplied image, not a CSS approximation. */
html body .abyss-logo-mark{background-image:url('/brand/abyss-tunnel-logo.jpg')!important;background-size:150% 150%!important;background-position:center top!important;background-repeat:no-repeat!important;background-color:#050505!important;overflow:hidden!important}
html body .abyss-logo-mark:before{content:none!important;display:none!important}
html body .login-visual .visual-orbit{display:block!important;position:relative!important;top:auto!important;left:auto!important;inset:auto!important;width:min(39vw,440px)!important;max-width:440px!important;height:auto!important;aspect-ratio:auto!important;align-self:center!important;margin:0 auto!important;border:0!important;border-radius:0!important;background:none!important;box-shadow:none!important;filter:none!important;mask-image:none!important;opacity:1!important;object-fit:contain!important;mix-blend-mode:screen!important;z-index:1!important}
html body .login-visual .visual-orbit:before,html body .login-visual .visual-orbit:after{display:none!important;content:none!important}
html body .login-visual .visual-eyebrow,html body .login-visual h2,html body .login-visual p{display:none!important}
@media(max-width:900px){html body .login-visual .visual-orbit{width:min(34vw,330px)!important;max-width:330px!important}}

/* Desktop/tablet reference layout: the navigation rail stays visible beside the workspace. */
@media(min-width:851px){
 html body main.app-shell .sidebar{
  transform:translateX(0)!important;
  width:clamp(178px,15vw,220px)!important;
  left:0!important;right:auto!important;
  overflow-y:auto!important;
 }
 html body main.app-shell #menuToggle{display:none!important}
 html body main.app-shell .workspace{
  margin:0!important;
  width:100%!important;
  max-width:none!important;
  box-sizing:border-box!important;
  padding:24px 24px 42px!important;
 }
 html body main.app-shell .workspace .top{padding-top:0!important}
}
/* Preserve the supplied logo while reducing the compressed JPEG's near-black square edge. */
html body .login-visual .visual-orbit{filter:contrast(1.7) brightness(1.4)!important}

/* Final visual QA: let the supplied logo image blend with the page starfield instead of an isolated JPEG tile. */
html body .login-layout{isolation:auto!important}
html body .login-visual{z-index:auto!important;isolation:auto!important}

/* Tablet width: allow all reference quick-detail rows to determine the card height instead of clipping them. */
@media (min-width:851px) and (max-width:1150px){
 html body main.app-shell>.workspace>#dashboardQuickCard{
  height:auto!important;min-height:220px!important;max-height:none!important;overflow:visible!important
 }
}

/* Soften the supplied JPEG's rectangular edge while preserving the eclipse, rays, and wordmark. */
html body .login-visual .visual-orbit{
 -webkit-mask-image:radial-gradient(ellipse 72% 112% at 50% 46%,#000 48%,rgba(0,0,0,.94) 63%,rgba(0,0,0,.38) 82%,transparent 101%)!important;
 mask-image:radial-gradient(ellipse 72% 112% at 50% 46%,#000 48%,rgba(0,0,0,.94) 63%,rgba(0,0,0,.38) 82%,transparent 101%)!important;
}

/* Restore the small login footer shown in the supplied reference while keeping it outside the form card. */
.login-reference-footer{position:fixed!important;left:clamp(20px,4.5vw,70px)!important;bottom:20px!important;z-index:3!important;width:min(560px,43vw)!important;display:flex!important;align-items:center!important;justify-content:space-between!important;gap:22px!important;color:rgba(210,212,218,.62)!important;font-size:10px!important;line-height:1.7!important;direction:ltr!important}
.login-reference-footer .login-footer-links{display:flex!important;align-items:center!important;gap:14px!important;flex-wrap:wrap!important}
.login-reference-footer a{color:rgba(220,222,228,.68)!important;text-decoration:none!important;white-space:nowrap!important;font-size:10px!important}
.login-reference-footer a:hover{color:#eee!important}
.login-reference-footer .login-footer-brand{text-align:right!important;direction:ltr!important;white-space:nowrap!important;letter-spacing:.08em!important;color:rgba(218,220,225,.70)!important}
.login-reference-footer .login-footer-brand small{display:block!important;color:rgba(170,172,180,.48)!important;font-size:8px!important;letter-spacing:.14em!important}
@media(max-width:850px){.login-reference-footer{position:relative!important;left:auto!important;bottom:auto!important;width:min(432px,calc(100vw - 28px))!important;max-width:432px!important;margin:14px auto 0!important;gap:12px!important;font-size:9px!important}.login-reference-footer .login-footer-links{gap:9px!important}.login-reference-footer a{font-size:9px!important}.login-reference-footer .login-footer-brand{font-size:9px!important}}
@media(max-width:380px){.login-reference-footer{flex-direction:column!important;align-items:flex-start!important}.login-reference-footer .login-footer-brand{text-align:left!important}}

/* Final reference QA: fit quick details and tablet toolbar without changing page structure. */
@media(min-width:1151px){
 html body main.app-shell>.workspace>#dashboardQuickCard{
  height:220px!important;min-height:220px!important;max-height:220px!important;overflow:hidden!important;padding:10px!important
 }
 html body main.app-shell>.workspace>#dashboardQuickDetails{
  gap:4px!important;margin-top:6px!important
 }
 html body main.app-shell>.workspace>#dashboardQuickDetails .quick-detail-row{
  padding:4px 7px!important;gap:6px!important;border-radius:9px!important;min-height:0!important
 }
 html body main.app-shell>.workspace>#dashboardQuickDetails .quick-detail-copy{gap:1px!important}
 html body main.app-shell>.workspace>#dashboardQuickDetails .quick-detail-copy>.small{
  font-size:9px!important;line-height:1.2!important
 }
 html body main.app-shell>.workspace>#dashboardQuickDetails .quick-detail-meta{
  font-size:8px!important;line-height:1.15!important
 }
 html body main.app-shell>.workspace>#dashboardQuickDetails .quick-detail-row>strong{
  max-width:50%!important;overflow:hidden!important;text-overflow:ellipsis!important;white-space:nowrap!important;
  font-size:10px!important;line-height:1.15!important
 }
}
@media(min-width:851px) and (max-width:1150px){
 html body main.app-shell>.workspace>.top>.tools{gap:4px!important;min-width:0!important}
 html body main.app-shell>.workspace>.top>.tools>.top-tools-search{
  width:145px!important;max-width:145px!important;min-width:115px!important;flex:0 1 145px!important;
  padding:6px 8px!important;font-size:10px!important
 }
 html body main.app-shell>.workspace>.top>.tools>button{
  min-height:32px!important;height:32px!important;padding:5px 7px!important;font-size:10px!important;white-space:nowrap!important;flex:0 1 auto!important
 }
 html body main.app-shell>.workspace>.top>.tools>#abyssThemeDock{
  width:132px!important;max-width:132px!important;min-width:0!important;flex:0 0 132px!important;
  gap:4px!important;padding:4px!important;font-size:9px!important
 }
 html body main.app-shell>.workspace>.top>.tools>#abyssThemeDock>span:not(.theme-mark){display:none!important}
 html body main.app-shell>.workspace>.top>.tools>#abyssThemeDock>#abyssThemeSelect{
  width:96px!important;max-width:96px!important;min-width:0!important;padding:3px!important;font-size:9px!important
 }
}
/* Smoothness budget: keep compositor-driven motion and avoid costly backdrop filters on touch devices. */
#abyssParticleCanvas{position:fixed!important;inset:0!important;z-index:0!important;width:100%!important;height:100%!important;pointer-events:none!important}
#abyssMenuShade{will-change:opacity}
.sidebar{will-change:transform}
/* Re-enable restrained glass on the main surface with a small, bounded blur budget. */
html body main.app-shell .workspace .card,
html body main.app-shell .workspace .panel,
html body main.app-shell .workspace .box{
 backdrop-filter:blur(8px) saturate(110%)!important;
 -webkit-backdrop-filter:blur(8px) saturate(110%)!important;
}
html body main.app-shell .workspace button,
html body main.app-shell .workspace .button-link,
html body main.app-shell .workspace .nav-item{
 backdrop-filter:blur(4px) saturate(108%)!important;
 -webkit-backdrop-filter:blur(4px) saturate(108%)!important;
}
@media(pointer:coarse),(max-width:850px){
 html body main.app-shell .workspace .card,
 html body main.app-shell .workspace .panel,
 html body main.app-shell .workspace .box{
  backdrop-filter:blur(6px) saturate(108%)!important;
  -webkit-backdrop-filter:blur(6px) saturate(108%)!important;
 }
 html body main.app-shell .workspace button,
 html body main.app-shell .workspace .button-link,
 html body main.app-shell .workspace .nav-item{
  backdrop-filter:blur(3px) saturate(106%)!important;
  -webkit-backdrop-filter:blur(3px) saturate(106%)!important;
 }
}
/* Keep the frosted-glass finish on repeated surfaces without paying for 20px blur per card. */
html body main.app-shell .workspace .profile,
html body main.app-shell .workspace .profile-setting,
html body main.app-shell .workspace .metric-pill,
html body main.app-shell .workspace .extra-box,
html body main.app-shell .workspace .client,
html body main.app-shell .workspace .client-card{
 backdrop-filter:blur(8px) saturate(110%)!important;
 -webkit-backdrop-filter:blur(8px) saturate(110%)!important;
}
@media(pointer:coarse),(max-width:850px){
 html body main.app-shell .workspace .profile,
 html body main.app-shell .workspace .profile-setting,
 html body main.app-shell .workspace .metric-pill,
 html body main.app-shell .workspace .extra-box,
 html body main.app-shell .workspace .client,
 html body main.app-shell .workspace .client-card{
  backdrop-filter:blur(6px) saturate(108%)!important;
  -webkit-backdrop-filter:blur(6px) saturate(108%)!important;
 }
}
/* Preserve the reference login glass surface on touch devices with a restrained blur. */
@media(hover:none),(pointer:coarse){
 html body .login-layout>.card{
  backdrop-filter:blur(6px) saturate(108%)!important;
  -webkit-backdrop-filter:blur(6px) saturate(108%)!important;
 }
}
@media(prefers-reduced-motion:reduce){
 html body:before{animation:none!important;transform:none!important}
 #abyssParticleCanvas{display:none!important}
 .sidebar,#abyssMenuShade,.nav-item,button,a{scroll-behavior:auto!important;transition:none!important;animation:none!important}
}


/* Responsive polish: preserve a readable mobile toolbar and prevent table-column clipping. */
@media(max-width:700px){
 html body main.app-shell>.workspace>.top>.tools{
  display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;grid-auto-flow:row!important;
  width:100%!important;max-width:100%!important;min-width:0!important;gap:5px!important;overflow:visible!important
 }
 html body main.app-shell>.workspace>.top>.tools>#globalSearch{
  grid-column:1/-1!important;width:100%!important;max-width:100%!important;min-width:0!important;flex:none!important
 }
 html body main.app-shell>.workspace>.top>.tools>#abyssThemeDock{
  grid-column:span 2!important;width:100%!important;max-width:100%!important;min-width:0!important;flex:none!important
 }
 html body main.app-shell>.workspace>.top>.tools>#abyssThemeDock select{
  width:auto!important;max-width:calc(100% - 20px)!important;min-width:0!important
 }
 html body main.app-shell>.workspace>.top>.tools>.account-badge{
  grid-column:span 2!important;justify-content:center!important;min-width:0!important;max-width:100%!important
 }
 html body main.app-shell>.workspace>.top>.tools>button{
  width:100%!important;min-width:0!important;flex:none!important;min-height:36px!important;padding:6px 4px!important
 }
 html body .workspace #clients .clients-table-scroll{
  overflow:visible!important;border:0!important;background:transparent!important;border-radius:0!important
 }
 html body .workspace #clients .clients-table{
  display:block!important;width:100%!important;min-width:0!important;border-spacing:0!important;font-size:12px!important
 }
 html body .workspace #clients .clients-table thead{display:none!important}
 html body .workspace #clients .clients-table tbody{display:grid!important;gap:9px!important}
 html body .workspace #clients .clients-table tbody tr{
  display:grid!important;grid-template-columns:minmax(0,1fr) minmax(0,1fr)!important;gap:4px 10px!important;
  padding:10px!important;border:1px solid var(--ab-line)!important;border-radius:12px!important;
  background:linear-gradient(145deg,rgba(16,16,17,.94),rgba(6,6,7,.96))!important
 }
 html body .workspace #clients .clients-table tbody tr:last-child td{border-bottom:0!important}
 html body .workspace #clients .clients-table td{
  display:block!important;min-width:0!important;padding:5px 2px!important;border:0!important;
  white-space:normal!important;overflow-wrap:anywhere!important
 }
 html body .workspace #clients .clients-table td:nth-child(1){grid-column:1!important;grid-row:1!important}
 html body .workspace #clients .clients-table td:nth-child(2){grid-column:2!important;grid-row:1!important;text-align:left!important}
 html body .workspace #clients .clients-table td:nth-child(3){grid-column:1!important;grid-row:2!important}
 html body .workspace #clients .clients-table td:nth-child(4){grid-column:2!important;grid-row:2!important;direction:ltr!important;text-align:right!important}
 html body .workspace #clients .clients-table td:nth-child(5){grid-column:1/-1!important;grid-row:3!important}
 html body .workspace #clients .clients-table .actions{display:flex!important;flex-wrap:wrap!important;gap:5px!important}
 html body .workspace #clients .client-pagination{display:flex!important;flex-wrap:wrap!important;gap:8px!important;justify-content:space-between!important}
}
/* Align the touch drawer trigger with its right-hand entrance in the RTL mobile layout. */
@media(max-width:850px){
 html body main.app-shell>#menuToggle{left:auto!important;right:14px!important}
}
/* Mobile fit pass: preserve the centered brand and every control while reducing excess toolbar height. */
@media(max-width:700px){
 html body main.app-shell>.workspace>.top{gap:5px!important;padding-bottom:4px!important}
 html body main.app-shell>.workspace>.top>.abyss-brand-row{margin-bottom:0!important;padding-top:0!important;padding-bottom:0!important}
 html body main.app-shell>.workspace>.top>.tools{gap:4px!important;row-gap:4px!important;padding:1px 0 4px!important}
 html body main.app-shell>.workspace>.top>.tools>*{min-height:32px!important;height:auto!important;padding:5px 5px!important;font-size:10px!important;line-height:1.15!important}
 html body main.app-shell>.workspace>.top>.tools>#globalSearch{min-height:34px!important;height:34px!important;padding:6px 9px!important}
 html body main.app-shell>.workspace>.top>.tools>#abyssThemeDock{min-height:34px!important;padding:3px 5px!important}
 html body main.app-shell>.workspace>.top>.tools>#abyssThemeDock select{font-size:10px!important;padding:3px!important;line-height:1.1!important}
 html body main.app-shell>.workspace>.top>.tools>.account-badge{min-height:34px!important;padding:4px 6px!important}
}

 /* Mobile drawer fixes: one control at a time, no repeated brand image, and one scrollable drawer. */
 @media(max-width:850px){
  /* Keep one accessible floating drawer trigger; hide it only while the drawer is open. */
  html body main.app-shell>#menuToggle{
   position:fixed!important;top:max(12px,env(safe-area-inset-top))!important;
   left:auto!important;right:14px!important;z-index:10021!important;
   display:inline-flex!important;align-items:center!important;justify-content:center!important;
   width:42px!important;min-width:42px!important;height:42px!important;min-height:42px!important;
   margin:0!important;padding:0!important;border-radius:12px!important;
   font-family:system-ui,sans-serif!important;font-size:22px!important;line-height:1!important;
   color:var(--ab-text)!important;background:rgba(15,15,16,.94)!important;
   border:1px solid rgba(190,193,200,.25)!important;box-shadow:0 8px 24px rgba(0,0,0,.3)!important;
   backdrop-filter:blur(8px)!important;-webkit-backdrop-filter:blur(8px)!important;
   transition:opacity .16s ease,transform .16s ease!important
  }
  html body.abyss-menu-open main.app-shell>#menuToggle{visibility:hidden!important;opacity:0!important;pointer-events:none!important;transform:scale(.9)!important}
  html body main.app-shell>aside.sidebar{
   overflow-y:auto!important;overflow-x:hidden!important;
   -webkit-overflow-scrolling:touch!important;overscroll-behavior:contain!important;touch-action:pan-y!important
  }
  html body main.app-shell>aside.sidebar>.side-brand{
   position:sticky!important;top:0!important;z-index:10014!important;
   display:flex!important;align-items:center!important;gap:10px!important;
   min-height:58px!important;margin:0 0 6px!important;padding:8px 10px 10px!important;
   background:linear-gradient(180deg,rgba(7,7,8,.99),rgba(7,7,8,.96))!important;
   border-bottom:1px solid rgba(185,188,194,.14)!important
  }
  /* The logo is reserved for login; keep the drawer header minimal. */
  html body main.app-shell>aside.sidebar>.side-brand .abyss-logo-mark,
  html body main.app-shell>aside.sidebar>.side-brand .abyss-logo-image{display:none!important}
  html body main.app-shell>aside.sidebar>.side-brand .brand-name{display:flex!important;flex:1 1 auto!important;min-width:0!important}
  html body main.app-shell>aside.sidebar>.side-brand{justify-content:space-between!important;min-height:58px!important}
  html body main.app-shell>aside.sidebar>.side-nav{display:flex!important;flex-direction:column!important;flex:0 0 auto!important;min-height:max-content!important;height:auto!important;overflow:visible!important;overscroll-behavior:visible!important;padding-bottom:24px!important}
  html body main.app-shell>aside.sidebar{display:flex!important;flex-direction:column!important;min-height:0!important}
  html body main.app-shell>aside.sidebar>.side-caption,html body main.app-shell>aside.sidebar>.side-nav,html body main.app-shell>aside.sidebar>.sidebar-account-badge{flex-shrink:0!important}
  html body main.app-shell>aside.sidebar>.side-caption.side-caption-top{padding-top:8px!important}
  html body main.app-shell>aside.sidebar>.side-brand .sidebar-close{
   position:absolute!important;top:8px!important;right:8px!important;inset-inline-start:auto!important;
   display:flex!important;flex:0 0 24px!important;width:24px!important;height:28px!important;
   min-width:24px!important;min-height:28px!important;margin:0!important;padding:0!important;
   border-radius:0!important;align-items:center!important;justify-content:center!important;
   background:transparent!important;border:0!important;outline:0!important;
   color:var(--ab-text)!important;font-family:Arial,sans-serif!important;font-size:16px!important;
   font-weight:300!important;line-height:1!important;box-shadow:none!important;backdrop-filter:none!important;
   -webkit-backdrop-filter:none!important;z-index:10015!important
  }
  html body main.app-shell>aside.sidebar>.side-brand{position:sticky!important;top:0!important;z-index:10014!important;padding-right:34px!important}

 }
 @media(min-width:851px){html body main.app-shell .sidebar-close{display:none!important}}


/* Keep the drawer header pinned while scrolling; branding itself is text-only and styled in ABYSS_FINAL_LAYOUT_CSS. */
html body main.app-shell>aside.sidebar>.side-brand{position:sticky!important;top:0!important;z-index:10014!important}


/* Desktop/tablet reference: preserve the compact AbyssTunnel brand above navigation. */
@media(min-width:701px){
 html body main.app-shell>aside.sidebar>.side-brand{display:flex!important;visibility:visible!important;opacity:1!important}
 html body main.app-shell>aside.sidebar>.side-caption.side-caption-top{display:none!important}
}
/* Keep project links attached to the end of the scrollable navigation on every viewport. */
html body main.app-shell>aside.sidebar>.side-nav>.abyss-utility-links{
 display:flex!important;visibility:visible!important;opacity:1!important;
 grid-column:1/-1!important;align-items:center!important;justify-content:flex-start!important;
 flex-wrap:wrap!important;position:relative!important;inset:auto!important;
 gap:6px!important;margin:10px 0 12px!important;padding:8px 0!important;
}
html body main.app-shell>aside.sidebar>.side-nav>.abyss-utility-links a{
 display:inline-flex!important;visibility:visible!important;opacity:1!important;
 min-height:34px!important;align-items:center!important;justify-content:center!important;
}
/* Keep creator links visible in the sidebar on wide layouts as well as in the drawer. */
html body main.app-shell>aside.sidebar>.abyss-utility-links{
 display:flex!important;visibility:visible!important;opacity:1!important;
 align-items:center!important;flex-wrap:wrap!important;position:relative!important;
 flex:0 0 auto!important;gap:6px!important;margin:10px 0 12px!important;
}
html body main.app-shell>aside.sidebar>.abyss-utility-links a{
 display:inline-flex!important;visibility:visible!important;opacity:1!important;
 min-height:34px!important;align-items:center!important;justify-content:center!important;
}
/* Global search finds panel sections and actions; the Users page keeps its own client filter. */
html body .workspace>.top>.tools{position:relative!important;overflow:visible!important}
.global-search-results{
 position:absolute!important;top:calc(100% + 7px)!important;right:0!important;
 z-index:120!important;width:min(360px,92vw)!important;max-height:320px!important;
 overflow:auto!important;padding:6px!important;border:1px solid var(--ab-line)!important;
 border-radius:12px!important;background:rgba(12,12,13,.98)!important;
 box-shadow:0 18px 45px rgba(0,0,0,.55)!important;backdrop-filter:blur(16px)!important;
}
.global-search-results[hidden]{display:none!important}
.global-search-result,.global-search-empty{
 display:block!important;width:100%!important;text-align:right!important;
 min-height:38px!important;padding:9px 11px!important;margin:0!important;
 border:0!important;border-radius:8px!important;background:transparent!important;
 color:var(--ab-text)!important;font:inherit!important;font-size:12px!important;
}
.global-search-result:hover,.global-search-result:focus{background:var(--ab-glass)!important;outline:1px solid var(--ab-line)!important}
.global-search-empty{color:var(--ab-muted)!important}

/* Menu branding is text-only across every dashboard/menu breakpoint. The full logo stays on login. */
html body main.app-shell .abyss-brand-row .abyss-logo-mark,
html body main.app-shell .abyss-brand-row .abyss-logo-image,
html body main.app-shell .abyss-brand-row .abyss-logo-svg{display:none!important}
html body main.app-shell>aside.sidebar>.side-brand{
  justify-content:flex-start!important;gap:0!important;
  min-height:54px!important;margin:0 0 12px!important;
  padding:10px 8px 14px!important;
  background:transparent!important;border:0!important;border-radius:0!important;
  box-shadow:none!important;backdrop-filter:none!important;-webkit-backdrop-filter:none!important
}
html body main.app-shell>aside.sidebar>.side-brand .brand-name{
  display:grid!important;flex:1 1 auto!important;width:100%!important;
  min-width:0!important;margin:0!important;padding:0!important;
  text-align:start!important;justify-content:start!important
}
html body main.app-shell>.workspace>.top>.abyss-brand-row .brand-name{
  margin:0!important;padding:0!important;background:transparent!important;
  border:0!important;box-shadow:none!important
}

/* Final user-detail overflow guard: long usage values must never collide with icons or labels. */
html body main.app-shell .client-details-panel,
html body main.app-shell .client-details-panel *{min-width:0;box-sizing:border-box}
html body main.app-shell .client-detail-list>div{gap:12px;align-items:flex-start}
html body main.app-shell .client-detail-list>div>b{
 display:block;flex:1 1 auto;width:auto;max-width:68%;min-width:0;
 text-align:left;overflow-wrap:anywhere;word-break:normal;
}
html body main.app-shell .client-detail-list>div>b bdi{
 display:inline-block;max-width:100%;white-space:normal;unicode-bidi:isolate;
 font-variant-numeric:tabular-nums;overflow-wrap:anywhere;
}
html body main.app-shell .client-detail-list>div:nth-child(2)>b{
 font-size:clamp(10px,1vw,12px);letter-spacing:0;
}
@media(max-width:1150px){
 html body main.app-shell .client-details-panel{grid-row:2!important;position:relative!important;top:auto!important;align-self:start!important}
}

/* Final safeguard: the menu wordmark is plain text, never a boxed logo or image. */
html body main.app-shell>aside.sidebar>.side-brand,
html body main.app-shell>aside.sidebar>.side-brand .brand-name,
html body main.app-shell>aside.sidebar>.side-brand .brand-name small{
  background:transparent!important;background-image:none!important;
  border:0!important;border-radius:0!important;outline:0!important;
  box-shadow:none!important;filter:none!important;
}
html body main.app-shell>aside.sidebar>.side-brand:before,
html body main.app-shell>aside.sidebar>.side-brand:after,
html body main.app-shell>aside.sidebar>.side-brand .brand-name:before,
html body main.app-shell>aside.sidebar>.side-brand .brand-name:after{
  content:none!important;display:none!important;
}
html body main.app-shell>aside.sidebar>.side-brand img,
html body main.app-shell>aside.sidebar>.side-brand svg,
html body main.app-shell>aside.sidebar>.side-brand .abyss-logo-image,
html body main.app-shell>aside.sidebar>.side-brand .abyss-logo-mark{
  display:none!important;
}
/* Keep the AbyssTunnel · I.T.A. wordmark in every menu; remove only its circular mark. */
html body main.app-shell>aside.sidebar>.side-brand .brand-name{
  display:grid!important;visibility:visible!important;opacity:1!important;
}

/* Final UI quality pass: compact black dashboard, clear controls and readable client actions. */
html body{background-color:var(--ab-bg)!important;color:var(--ab-text)!important}
html body:before{opacity:.14!important}
html body main.app-shell>.workspace{align-content:start!important;grid-auto-rows:min-content!important;row-gap:14px!important}
html body main.app-shell>.workspace>.card{min-width:0!important;max-width:100%!important;background:linear-gradient(145deg,color-mix(in srgb,var(--ab-panel) 92%,var(--ab-accent) 3%),var(--ab-panel))!important;border-color:var(--ab-line)!important;box-shadow:0 12px 30px color-mix(in srgb,var(--ab-bg) 28%,transparent),inset 0 1px 0 color-mix(in srgb,var(--ab-text) 5%,transparent)!important}
html body main.app-shell .workspace input:not([type=checkbox]):not([type=radio]),html body main.app-shell .workspace select,html body main.app-shell .workspace textarea{background:var(--ab-input)!important;color:var(--ab-text)!important;border:1px solid var(--ab-line)!important;min-width:0!important;max-width:100%!important}
html body main.app-shell .workspace input::placeholder,html body main.app-shell .workspace textarea::placeholder{color:var(--ab-muted)!important;opacity:1}
html body main.app-shell .workspace button,html body main.app-shell .workspace .button-link{font-family:inherit!important;line-height:1.35!important;white-space:normal!important;overflow-wrap:anywhere!important;min-width:0!important;max-width:100%!important;cursor:pointer!important}
html body main.app-shell .workspace button:disabled{opacity:.58!important;cursor:wait!important;transform:none!important}
html body main.app-shell .workspace button.primary{background:linear-gradient(145deg,color-mix(in srgb,var(--ab-accent) 28%,var(--ab-panel)),var(--ab-panel))!important;color:var(--ab-text)!important;border:1px solid color-mix(in srgb,var(--ab-accent) 58%,var(--ab-line))!important;font-weight:800!important}
html body main.app-shell .workspace button:not(.primary):not(.danger),html body main.app-shell .workspace .button-link{background:color-mix(in srgb,var(--ab-panel) 94%,var(--ab-accent) 6%)!important;color:var(--ab-text)!important;border:1px solid var(--ab-line)!important}
html body main.app-shell .workspace button.danger{background:color-mix(in srgb,var(--ab-panel) 78%,#6f252d 22%)!important;color:color-mix(in srgb,var(--ab-text) 24%,#ffd7d9)!important;border-color:color-mix(in srgb,var(--ab-line) 35%,#a34a55)!important}
html body main.app-shell .workspace button:focus-visible,html body main.app-shell .workspace input:focus-visible,html body main.app-shell .workspace select:focus-visible,html body main.app-shell .workspace a:focus-visible{outline:2px solid var(--ab-accent)!important;outline-offset:2px!important}
html body main.app-shell .workspace .field{display:grid!important;gap:7px!important;min-width:0!important;color:var(--ab-muted)!important;font-size:12px!important}
html body main.app-shell .workspace .field>span{display:block!important;font-size:12px!important;font-weight:650!important;line-height:1.6!important;color:var(--ab-text)!important}
html body main.app-shell .workspace .field input{width:100%!important;height:46px!important;padding:10px 12px!important;border-radius:11px!important;font-size:14px!important}
html body main.app-shell>.workspace>#createServiceCard .creation-fields-general,html body main.app-shell>.workspace>#createServiceCard .creation-fields-limits{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:12px!important}
html body main.app-shell>.workspace>#createServiceCard .creation-submit-row{display:flex!important;align-items:center!important;justify-content:space-between!important;gap:12px!important;flex-wrap:wrap!important;margin-top:16px!important;padding-top:14px!important;border-top:1px solid var(--ab-line)!important}
html body main.app-shell>.workspace>#createServiceCard .creation-submit-row button{min-width:150px!important;min-height:44px!important}
html body main.app-shell>.workspace>#dashboardQuickCard{height:auto!important;min-height:320px!important;max-height:none!important;overflow:visible!important;display:flex!important;flex-direction:column!important;gap:10px!important;padding:15px!important}
html body main.app-shell>.workspace>#dashboardQuickCard #dashboardQuickDetails{display:grid!important;gap:7px!important;margin:0!important}
html body main.app-shell>.workspace>#dashboardQuickCard #dashboardQuickDetails .quick-detail-row{min-width:0!important;padding:8px 9px!important;gap:8px!important}
html body main.app-shell>.workspace>#dashboardQuickCard #dashboardQuickDetails .quick-detail-copy{min-width:0!important}
html body main.app-shell>.workspace>#dashboardQuickCard #dashboardQuickDetails .quick-detail-row>strong{max-width:55%!important;min-width:0!important;white-space:normal!important;overflow-wrap:anywhere!important;text-overflow:clip!important;font-size:11px!important;line-height:1.35!important}
html body main.app-shell>.workspace>#dashboardQuickCard .dashboard-quick-actions{display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:8px!important;margin-top:auto!important;min-width:0!important}
html body main.app-shell>.workspace>#dashboardQuickCard .dashboard-quick-actions button{display:flex!important;align-items:center!important;justify-content:flex-start!important;gap:9px!important;min-height:54px!important;padding:8px 9px!important;text-align:right!important;border-radius:11px!important;background:linear-gradient(145deg,color-mix(in srgb,var(--ab-panel) 90%,var(--ab-accent) 7%),var(--ab-panel))!important;border:1px solid var(--ab-line)!important;color:var(--ab-text)!important}
html body main.app-shell>.workspace>#dashboardQuickCard .dashboard-quick-actions button>span:first-child{display:grid!important;place-items:center!important;flex:0 0 27px!important;width:27px!important;height:27px!important;border-radius:8px!important;background:var(--ab-glass)!important;color:var(--ab-accent)!important;font-size:15px!important}
html body main.app-shell>.workspace>#dashboardQuickCard .dashboard-quick-actions button>span:last-child{display:grid!important;gap:2px!important;min-width:0!important}
html body main.app-shell>.workspace>#dashboardQuickCard .dashboard-quick-actions b{font-size:10px!important;line-height:1.35!important}
html body main.app-shell>.workspace>#dashboardQuickCard .dashboard-quick-actions small{font-size:8px!important;line-height:1.3!important;color:var(--ab-muted)!important}
html body main.app-shell>.workspace>#dashboardQuickCard .dashboard-action-status{min-height:18px!important;font-size:10px!important;line-height:1.5!important;color:var(--ab-muted)!important;overflow-wrap:anywhere!important}
html body main.app-shell .workspace .clients-table .actions{display:flex!important;align-items:center!important;justify-content:flex-start!important;flex-wrap:wrap!important;gap:5px!important;min-width:0!important;max-width:100%!important}
html body main.app-shell .workspace .clients-table .actions .client-action{display:inline-flex!important;align-items:center!important;justify-content:center!important;gap:4px!important;width:auto!important;min-width:0!important;height:auto!important;min-height:31px!important;padding:5px 7px!important;font-size:10px!important;line-height:1.2!important;white-space:nowrap!important;border-radius:8px!important}
html body main.app-shell .workspace .clients-table .actions .client-action>span:first-child{font-size:11px!important;line-height:1!important}
html body main.app-shell .workspace .clients-table .actions .client-action>span:last-child{font-size:9px!important}
html body main.app-shell .workspace .copy-icon-btn.copied{color:var(--ab-text)!important;border-color:var(--ab-accent)!important}
html body main.app-shell .workspace .client-detail-list b,html body main.app-shell .workspace .num,html body main.app-shell .workspace .dashboard-component{font-variant-numeric:tabular-nums!important;overflow-wrap:anywhere!important;word-break:normal!important;min-width:0!important}
html body main.app-shell .workspace .global-search-results,html body main.app-shell .workspace .client-pagination,html body main.app-shell .workspace .actions{min-width:0!important;max-width:100%!important}
@media(max-width:1150px){html body main.app-shell>.workspace>#dashboardQuickCard{min-height:0!important}}
@media(max-width:850px){
 html body main.app-shell>.workspace{padding-left:12px!important;padding-right:12px!important;gap:12px!important}
 html body main.app-shell>.workspace>#dashboardQuickCard{width:100%!important;min-height:0!important;grid-column:1!important}
 html body main.app-shell>.workspace>#dashboardQuickCard .dashboard-quick-actions{grid-template-columns:repeat(2,minmax(0,1fr))!important}
 html body main.app-shell>.workspace .clients-table .actions{gap:4px!important}
 html body main.app-shell>.workspace .clients-table .actions .client-action{min-height:34px!important;padding:6px!important}
 html body main.app-shell>.workspace .clients-table .actions .client-action>span:last-child{font-size:9px!important}
}
@media(max-width:560px){
 html body main.app-shell>.workspace>#createServiceCard .creation-fields-general,html body main.app-shell>.workspace>#createServiceCard .creation-fields-limits{grid-template-columns:minmax(0,1fr)!important}
 html body main.app-shell>.workspace>#createServiceCard .creation-submit-row{align-items:stretch!important}
 html body main.app-shell>.workspace>#createServiceCard .creation-submit-row button{width:100%!important}
 html body main.app-shell>.workspace .clients-table .actions{display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;width:100%!important}
 html body main.app-shell>.workspace .clients-table .actions .client-action{width:100%!important;white-space:normal!important}
}

/* Desktop dashboard completion: show the real recent-event feed under the monitoring row. */
html body main.app-shell>.workspace>#dashboardActivityCard:not(.nav-hidden){
 grid-column:1/-1!important;
 grid-row:4!important;
 display:block!important;
 width:100%!important;
 min-width:0!important;
 margin:0!important;
 padding:16px!important;
 min-height:250px!important;
 height:auto!important;
 align-self:start!important;
 background:linear-gradient(145deg,color-mix(in srgb,var(--ab-panel) 92%,var(--ab-accent) 3%),var(--ab-panel))!important;
 border:1px solid var(--ab-line)!important;
 border-radius:16px!important;
 box-shadow:0 12px 30px rgba(0,0,0,.24),inset 0 1px 0 rgba(255,255,255,.025)!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-head{
 display:flex!important;
 align-items:center!important;
 justify-content:space-between!important;
 gap:12px!important;
 flex-wrap:wrap!important;
 margin-bottom:12px!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-head .section-title{
 margin:0 0 3px!important;
 font-size:14px!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-more{
 display:inline-flex!important;
 align-items:center!important;
 justify-content:center!important;
 width:auto!important;
 min-width:0!important;
 min-height:36px!important;
 padding:8px 12px!important;
 border:1px solid var(--ab-line)!important;
 border-radius:9px!important;
 background:var(--ab-glass)!important;
 color:var(--ab-text)!important;
 font-size:11px!important;
 font-weight:650!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-grid{
 display:grid!important;
 grid-template-columns:repeat(2,minmax(0,1fr))!important;
 gap:10px!important;
 min-width:0!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-item{
 display:flex!important;
 flex-direction:column!important;
 justify-content:space-between!important;
 gap:11px!important;
 min-width:0!important;
 min-height:102px!important;
 padding:13px 14px!important;
 border:1px solid var(--ab-line)!important;
 border-radius:12px!important;
 background:linear-gradient(145deg,color-mix(in srgb,var(--ab-panel) 92%,var(--ab-accent) 3%),var(--ab-panel))!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-item.bad{
 border-color:rgba(209,117,117,.32)!important;
 background:linear-gradient(145deg,color-mix(in srgb,var(--ab-panel) 86%,#8b343b 14%),var(--ab-panel))!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-item.warning{
 border-color:rgba(195,160,98,.28)!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-item-meta{
 display:flex!important;
 align-items:center!important;
 justify-content:space-between!important;
 gap:8px!important;
 min-width:0!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-level{
 display:inline-flex!important;
 align-items:center!important;
 min-height:21px!important;
 padding:3px 7px!important;
 border:1px solid rgba(190,193,201,.16)!important;
 border-radius:7px!important;
 color:var(--ab-muted)!important;
 font-size:9px!important;
 line-height:1.2!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-item.bad .dashboard-activity-level{
 color:#f0b7b7!important;
 border-color:rgba(209,117,117,.34)!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-item.warning .dashboard-activity-level{
 color:#e2c998!important;
 border-color:rgba(195,160,98,.3)!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-item time{
 color:var(--ab-muted)!important;
 font-size:10px!important;
 line-height:1.4!important;
 direction:ltr!important;
 font-variant-numeric:tabular-nums!important;
 white-space:nowrap!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-item>strong{
 display:block!important;
 min-width:0!important;
 color:var(--ab-text)!important;
 font-size:12px!important;
 font-weight:650!important;
 line-height:1.7!important;
 overflow-wrap:anywhere!important;
}
html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-empty{
 grid-column:1/-1!important;
 min-height:64px!important;
 display:flex!important;
 align-items:center!important;
 padding:12px!important;
 color:var(--ab-muted)!important;
 border:1px dashed var(--ab-line)!important;
 border-radius:11px!important;
 font-size:11px!important;
}

/* Give desktop users room to read and click every client operation. */
@media(min-width:1151px){
 html body main.app-shell>.workspace .clients-layout{
  grid-template-columns:minmax(0,1.9fr) minmax(285px,.8fr)!important;
 }
 html body main.app-shell>.workspace .clients-layout .clients-table{
  width:100%!important;
  min-width:760px!important;
  table-layout:fixed!important;
 }
 html body main.app-shell>.workspace .clients-layout .clients-table th:nth-child(1),
 html body main.app-shell>.workspace .clients-layout .clients-table td:nth-child(1){width:15%!important}
 html body main.app-shell>.workspace .clients-layout .clients-table th:nth-child(2),
 html body main.app-shell>.workspace .clients-layout .clients-table td:nth-child(2){width:11%!important}
 html body main.app-shell>.workspace .clients-layout .clients-table th:nth-child(3),
 html body main.app-shell>.workspace .clients-layout .clients-table td:nth-child(3){width:16%!important}
 html body main.app-shell>.workspace .clients-layout .clients-table th:nth-child(4),
 html body main.app-shell>.workspace .clients-layout .clients-table td:nth-child(4){width:13%!important}
 html body main.app-shell>.workspace .clients-layout .clients-table th:nth-child(5),
 html body main.app-shell>.workspace .clients-layout .clients-table td:nth-child(5){width:45%!important}
 html body main.app-shell>.workspace .clients-layout .clients-table td:last-child{min-width:330px!important}
 html body main.app-shell>.workspace .clients-layout .clients-table .actions{
  display:grid!important;
  grid-template-columns:repeat(4,minmax(0,1fr))!important;
  align-items:stretch!important;
  justify-content:stretch!important;
  gap:6px!important;
  width:100%!important;
  min-width:0!important;
 }
 html body main.app-shell>.workspace .clients-layout .clients-table .actions .client-action{
  display:inline-flex!important;
  align-items:center!important;
  justify-content:center!important;
  gap:5px!important;
  width:100%!important;
  min-width:0!important;
  min-height:37px!important;
  height:auto!important;
  padding:7px 5px!important;
  border-radius:9px!important;
  font-size:11.5px!important;
  font-weight:650!important;
  line-height:1.35!important;
  white-space:normal!important;
  overflow-wrap:anywhere!important;
 }
 html body main.app-shell>.workspace .clients-layout .clients-table .actions .client-action>span:first-child{
  flex:0 0 auto!important;
  font-size:12px!important;
  line-height:1!important;
 }
 html body main.app-shell>.workspace .clients-layout .clients-table .actions .client-action>span:last-child{
  min-width:0!important;
  font-size:11px!important;
  line-height:1.3!important;
  text-align:center!important;
 }
 html body main.app-shell>.workspace .clients-layout .clients-table .actions .client-action-copy{
  background:linear-gradient(145deg,color-mix(in srgb,var(--ab-accent) 28%,var(--ab-panel)),var(--ab-panel))!important;
  color:var(--ab-text)!important;
  border-color:var(--ab-line)!important;
 }
 html body main.app-shell>.workspace .clients-layout .clients-table .actions .client-action:focus-visible{
  outline:2px solid var(--ab-accent)!important;
  outline-offset:2px!important;
 }
}
@media(min-width:851px) and (max-width:1150px){
 html body main.app-shell>.workspace>#dashboardActivityCard:not(.nav-hidden){
  grid-column:1/-1!important;grid-row:auto!important;width:100%!important;min-height:0!important;
 }
 html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-grid{
  grid-template-columns:repeat(2,minmax(0,1fr))!important;
 }
}
@media(max-width:850px){
 html body main.app-shell>.workspace>#dashboardActivityCard:not(.nav-hidden){
  grid-column:1!important;grid-row:auto!important;width:100%!important;min-height:0!important;
  padding:12px!important;margin:0!important;
 }
 html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-grid{
  grid-template-columns:minmax(0,1fr)!important;gap:7px!important;
 }
 html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-item{
  min-height:0!important;padding:10px!important;gap:7px!important;
 }
 html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-item>strong{
  font-size:11px!important;
 }
 html body main.app-shell>.workspace>#dashboardActivityCard .dashboard-activity-more{
  min-height:34px!important;font-size:10px!important;padding:7px 9px!important;
 }
}
</style>"""

ABYSS_THEME_ACCESSIBILITY_CSS = r"""<style id="abyss-theme-accessibility">
/* Light themes use real text contrast and deliberately different materials. */
html[data-abyss-theme="angel"]{
 --ab-bg:#f1eee6;
 --ab-panel:rgba(255,254,250,.985);
 --ab-line:rgba(91,72,39,.27);
 --ab-accent:#70572d;
 --ab-accent-hi:#41372a;
 --ab-text:#332e25;
 --ab-muted:#625a4d;
 --ab-glass:rgba(102,81,44,.065);
 --ab-glow:rgba(145,116,60,.085);
 --ab-input:rgba(255,255,252,.99);
 color-scheme:light
}
html[data-abyss-theme="paper"]{
 --ab-bg:#eff1f3;
 --ab-panel:rgba(255,255,255,.99);
 --ab-line:rgba(54,66,79,.22);
 --ab-accent:#4f6171;
 --ab-accent-hi:#344453;
 --ab-text:#252e37;
 --ab-muted:#56616d;
 --ab-glass:rgba(58,73,88,.045);
 --ab-glow:rgba(91,106,122,.06);
 --ab-input:rgba(255,255,255,.99);
 color-scheme:light
}
html[data-abyss-theme="angel"] body{
 background-color:#f1eee6!important;
 background-image:linear-gradient(145deg,#f7f4ed,#e9e2d4 58%,#f4f0e7)!important;
 color:#332e25!important
}
html[data-abyss-theme="paper"] body{
 background-color:#eff1f3!important;
 background-image:linear-gradient(145deg,#f7f8f9,#e9edf1 58%,#f1f3f5)!important;
 color:#252e37!important
}
html[data-abyss-theme="angel"] .workspace .card,
html[data-abyss-theme="angel"] .workspace .panel,
html[data-abyss-theme="angel"] .workspace .box,
html[data-abyss-theme="angel"] .workspace .hero,
html[data-abyss-theme="angel"] .workspace .metric,
html[data-abyss-theme="angel"] .workspace .client,
html[data-abyss-theme="angel"] .sidebar{
 background:linear-gradient(145deg,#fffefa,#f1ece1)!important;
 border-color:rgba(91,72,39,.25)!important;
 color:#332e25!important
}
html[data-abyss-theme="paper"] .workspace .card,
html[data-abyss-theme="paper"] .workspace .panel,
html[data-abyss-theme="paper"] .workspace .box,
html[data-abyss-theme="paper"] .workspace .hero,
html[data-abyss-theme="paper"] .workspace .metric,
html[data-abyss-theme="paper"] .workspace .client,
html[data-abyss-theme="paper"] .sidebar{
 background:linear-gradient(145deg,#fff,#edf0f3)!important;
 border-color:rgba(54,66,79,.22)!important;
 color:#252e37!important
}
html[data-abyss-theme="angel"] .workspace .section-title,
html[data-abyss-theme="angel"] .workspace .reference-page-head,
html[data-abyss-theme="angel"] .workspace .card h1,
html[data-abyss-theme="angel"] .workspace .card h2,
html[data-abyss-theme="angel"] .workspace .card h3{
 color:#70572d!important
}
html[data-abyss-theme="paper"] .workspace .section-title,
html[data-abyss-theme="paper"] .workspace .reference-page-head,
html[data-abyss-theme="paper"] .workspace .card h1,
html[data-abyss-theme="paper"] .workspace .card h2,
html[data-abyss-theme="paper"] .workspace .card h3{
 color:#435566!important
}
html[data-abyss-theme="angel"] .workspace .small,
html[data-abyss-theme="angel"] .workspace small,
html[data-abyss-theme="angel"] .workspace .muted,
html[data-abyss-theme="angel"] .workspace .hint{
 color:#625a4d!important
}
html[data-abyss-theme="paper"] .workspace .small,
html[data-abyss-theme="paper"] .workspace small,
html[data-abyss-theme="paper"] .workspace .muted,
html[data-abyss-theme="paper"] .workspace .hint{
 color:#56616d!important
}
html[data-abyss-theme="angel"] .sidebar .nav-item,
html[data-abyss-theme="angel"] .sidebar .side-caption,
html[data-abyss-theme="angel"] .sidebar .abyss-utility-links a,
html[data-abyss-theme="angel"] .sidebar .sidebar-quick-actions button{
 color:#4b4336!important
}
html[data-abyss-theme="paper"] .sidebar .nav-item,
html[data-abyss-theme="paper"] .sidebar .side-caption,
html[data-abyss-theme="paper"] .sidebar .abyss-utility-links a,
html[data-abyss-theme="paper"] .sidebar .sidebar-quick-actions button{
 color:#3e4b57!important
}
html[data-abyss-theme="angel"] .sidebar .nav-icon,
html[data-abyss-theme="angel"] .sidebar .nav-icon svg,
html[data-abyss-theme="paper"] .sidebar .nav-icon,
html[data-abyss-theme="paper"] .sidebar .nav-icon svg{
 opacity:.9!important
}
html[data-abyss-theme="angel"] .sidebar .nav-item.active{
 color:#443a2b!important;
 background:rgba(162,128,62,.16)!important;
 border-color:rgba(112,87,45,.32)!important;
 box-shadow:inset 3px 0 #806336!important
}
html[data-abyss-theme="paper"] .sidebar .nav-item.active{
 color:#344453!important;
 background:rgba(79,97,113,.12)!important;
 border-color:rgba(79,97,113,.28)!important;
 box-shadow:inset 3px 0 #526779!important
}
html[data-abyss-theme="angel"] .workspace button:not(.danger):not(.delete):not(.revoke),
html[data-abyss-theme="angel"] .workspace .btn,
html[data-abyss-theme="angel"] .workspace a.button,
html[data-abyss-theme="angel"] .workspace .button-link{
 color:#40372a!important
}
html[data-abyss-theme="paper"] .workspace button:not(.danger):not(.delete):not(.revoke),
html[data-abyss-theme="paper"] .workspace .btn,
html[data-abyss-theme="paper"] .workspace a.button,
html[data-abyss-theme="paper"] .workspace .button-link{
 color:#344453!important
}
html[data-abyss-theme="angel"] .workspace button.primary,
html[data-abyss-theme="angel"] .workspace .btn.primary,
html[data-abyss-theme="angel"] .workspace .button-link.primary{
 background:linear-gradient(145deg,#d3c095,#b69b67)!important;
 border-color:#9b804b!important;
 color:#282115!important
}
html[data-abyss-theme="paper"] .workspace button.primary,
html[data-abyss-theme="paper"] .workspace .btn.primary,
html[data-abyss-theme="paper"] .workspace .button-link.primary{
 background:linear-gradient(145deg,#718394,#536777)!important;
 border-color:#4a5e6e!important;
 color:#fff!important
}
html[data-abyss-theme="angel"] .workspace input,
html[data-abyss-theme="angel"] .workspace select,
html[data-abyss-theme="angel"] .workspace textarea{
 background:#fffefa!important;color:#332e25!important;border-color:rgba(91,72,39,.30)!important
}
html[data-abyss-theme="paper"] .workspace input,
html[data-abyss-theme="paper"] .workspace select,
html[data-abyss-theme="paper"] .workspace textarea{
 background:#fff!important;color:#252e37!important;border-color:rgba(54,66,79,.26)!important
}
html[data-abyss-theme="angel"] .workspace input::placeholder,
html[data-abyss-theme="angel"] .workspace textarea::placeholder,
html[data-abyss-theme="paper"] .workspace input::placeholder,
html[data-abyss-theme="paper"] .workspace textarea::placeholder{
 color:#756e62!important;opacity:1!important
}
html[data-abyss-theme="paper"] .workspace input::placeholder,
html[data-abyss-theme="paper"] .workspace textarea::placeholder{color:#65717c!important}
html[data-abyss-theme="paper"] .login-layout>.card button{
 background:linear-gradient(145deg,#718394,#536777)!important;
 color:#fff!important;border-color:#4a5e6e!important
}

/* The dashboard's legacy health/chart titles had fixed dark-theme colors with
   stronger selector specificity. Override those real card headings explicitly. */
html[data-abyss-theme="angel"] .workspace>#panelHealthCard>.section-title,
html[data-abyss-theme="angel"] .workspace>#dashboardUsageCard>.section-title{
 color:#70572d!important
}
html[data-abyss-theme="paper"] .workspace>#panelHealthCard>.section-title,
html[data-abyss-theme="paper"] .workspace>#dashboardUsageCard>.section-title{
 color:#435566!important
}
/* Touch-compact rules have higher specificity; keep the open drawer above its shade. */
@media(max-width:850px){
 html.void-touch-compact body.abyss-menu-open main.app-shell>aside.sidebar,
 html body.abyss-menu-open main.app-shell>aside.sidebar{
  z-index:10030!important
 }
 html body main.app-shell>#abyssMenuShade{z-index:10020!important}
}
</style>"""

ABYSS_FINAL_REVIEW_CSS = r"""<style id="abyss-final-review-polish">
/* Stable sidebar frame: main navigation scrolls; project links and account controls stay visible. */
html body main.app-shell>aside.sidebar{
 display:flex!important;flex-direction:column!important;align-self:stretch!important;
 box-sizing:border-box!important;height:100vh!important;height:100dvh!important;
 min-height:0!important;max-height:100dvh!important;overflow:hidden!important;
}
html body main.app-shell>aside.sidebar>.side-brand{
 flex:0 0 auto!important;min-height:52px!important;margin:0 0 7px!important;
 padding:9px 34px 10px 9px!important;position:relative!important;top:auto!important;
}
html body main.app-shell>aside.sidebar>.side-nav{
 display:flex!important;flex:1 1 0%!important;flex-direction:column!important;
 min-height:76px!important;height:auto!important;max-height:none!important;
 overflow-x:hidden!important;overflow-y:auto!important;-webkit-overflow-scrolling:touch!important;
 overscroll-behavior:contain!important;scrollbar-width:thin!important;
 scrollbar-color:color-mix(in srgb,var(--ab-muted) 42%,transparent) transparent!important;
 gap:2px!important;padding:2px 0 8px!important;
}
html body main.app-shell>aside.sidebar>.side-nav>.nav-item{
 flex:0 0 auto!important;min-height:28px!important;margin:0!important;
 padding:4px 7px!important;gap:7px!important;font-size:11px!important;line-height:1.2!important;
}
html body main.app-shell>aside.sidebar>.side-nav>.abyss-utility-links{
 display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))!important;
 flex:0 0 auto!important;align-items:stretch!important;justify-content:stretch!important;
 gap:4px!important;margin:6px 2px 4px!important;padding:0 2px 2px!important;position:relative!important;inset:auto!important
}
html body main.app-shell>aside.sidebar>.side-nav>.abyss-utility-links a{
 display:flex!important;min-width:0!important;max-width:100%!important;
 min-height:29px!important;height:auto!important;padding:4px 2px!important;
 align-items:center!important;justify-content:center!important;text-align:center!important;
 white-space:normal!important;overflow-wrap:anywhere!important;word-break:normal!important;
 font-size:10px!important;line-height:1.15!important
}
html body main.app-shell>aside.sidebar>.abyss-utility-links{
 display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;
 flex:0 0 auto!important;align-items:stretch!important;justify-content:stretch!important;
 gap:5px!important;margin:6px 3px 8px!important;padding:0!important;position:relative!important;inset:auto!important
}
html body main.app-shell>aside.sidebar>.abyss-utility-links a{
 display:flex!important;min-width:0!important;max-width:100%!important;
 min-height:33px!important;height:auto!important;padding:5px 6px!important;
 align-items:center!important;justify-content:center!important;text-align:center!important;
 white-space:normal!important;overflow-wrap:anywhere!important;word-break:normal!important;
 font-size:10px!important;line-height:1.25!important
}
html body main.app-shell>aside.sidebar>.abyss-utility-links a:last-child{grid-column:1/-1!important}
html body main.app-shell>aside.sidebar>.side-caption,
html body main.app-shell>aside.sidebar>.sidebar-account-badge,
html body main.app-shell>aside.sidebar>.sidebar-quick-actions,
html body main.app-shell>aside.sidebar>.sidebar-maker{flex:0 0 auto!important}
html body main.app-shell>aside.sidebar>.side-caption{margin:6px 0 3px!important;padding-top:0!important}
html body main.app-shell>aside.sidebar>.sidebar-account-badge{margin:4px 3px 0!important}
html body main.app-shell>aside.sidebar>.sidebar-quick-actions{margin:5px 3px 0!important;padding-top:6px!important;gap:5px!important}
html body main.app-shell>aside.sidebar>.sidebar-quick-actions button{
 min-width:0!important;min-height:34px!important;padding:6px 5px!important;
 font-size:10.5px!important;white-space:normal!important;overflow-wrap:anywhere!important
}
html body main.app-shell>aside.sidebar>.sidebar-maker{
 margin-top:6px!important;padding:7px 8px calc(7px + env(safe-area-inset-bottom))!important;line-height:1.4!important
}
html body main.app-shell>aside.sidebar>.side-nav::-webkit-scrollbar{width:5px}
html body main.app-shell>aside.sidebar>.side-nav::-webkit-scrollbar-track{background:transparent}
html body main.app-shell>aside.sidebar>.side-nav::-webkit-scrollbar-thumb{background:color-mix(in srgb,var(--ab-muted) 36%,transparent);border-radius:8px}
html body main.app-shell>#abyssMenuShade{
 background:rgba(5,6,8,.46)!important;z-index:10020!important;
 backdrop-filter:blur(1.5px)!important;-webkit-backdrop-filter:blur(1.5px)!important
}
html body main.app-shell>aside.sidebar{z-index:10030!important}
@media(max-width:850px){
 html body main.app-shell>aside.sidebar,html.void-touch-compact body main.app-shell>aside.sidebar{
  position:fixed!important;top:0!important;right:0!important;left:auto!important;bottom:0!important;
  width:min(320px,88vw)!important;max-width:88vw!important;height:100vh!important;height:100dvh!important;
  max-height:100dvh!important;min-height:0!important;
  overflow-x:hidden!important;overflow-y:hidden!important;
  transform:translateX(105%)!important;
  visibility:hidden!important;pointer-events:none!important;transition:transform .2s ease,visibility .2s ease!important;
  box-shadow:-18px 0 55px rgba(0,0,0,.26)!important
 }
 html body.abyss-menu-open main.app-shell>aside.sidebar,html.void-touch-compact body.abyss-menu-open main.app-shell>aside.sidebar{
  z-index:10030!important;transform:translateX(0)!important;visibility:visible!important;pointer-events:auto!important
 }
 html body:not(.abyss-menu-open) main.app-shell>aside.sidebar,html.void-touch-compact body:not(.abyss-menu-open) main.app-shell>aside.sidebar{
  transform:translateX(105%)!important;visibility:hidden!important;pointer-events:none!important
 }
 html body main.app-shell>aside.sidebar>.side-brand{
  position:relative!important;top:auto!important;z-index:auto!important;min-height:48px!important;
  padding-top:calc(8px + env(safe-area-inset-top))!important
 }
 html body main.app-shell>aside.sidebar>.side-nav{min-height:76px!important;flex:1 1 0%!important;gap:3px!important}
 html body main.app-shell>aside.sidebar>.side-nav>.nav-item{min-height:35px!important;padding:7px 8px!important;gap:8px!important;font-size:11.5px!important;line-height:1.35!important}
 html body main.app-shell>#abyssMenuShade,html.void-touch-compact body main.app-shell>#abyssMenuShade{display:block!important;z-index:10020!important}
 html body main.app-shell>#menuToggle,html.void-touch-compact body main.app-shell>#menuToggle{
  position:fixed!important;top:max(8px,env(safe-area-inset-top))!important;
  right:max(6px,env(safe-area-inset-right))!important;left:auto!important;bottom:auto!important;
  z-index:10021!important;display:inline-flex!important;width:40px!important;min-width:40px!important;
  height:40px!important;min-height:40px!important;padding:0!important
 }
 html body.abyss-menu-open main.app-shell>#menuToggle,html.void-touch-compact body.abyss-menu-open main.app-shell>#menuToggle{
  visibility:hidden!important;opacity:0!important;pointer-events:none!important
 }
}
@media(max-width:850px) and (max-height:680px){
 html body main.app-shell>aside.sidebar>.side-brand{min-height:42px!important;margin-bottom:4px!important}
 html body main.app-shell>aside.sidebar>.side-nav{min-height:56px!important;padding-bottom:5px!important;gap:2px!important}
 html body main.app-shell>aside.sidebar>.side-nav>.nav-item{min-height:30px!important;padding:4px 6px!important;font-size:10.5px!important}
 html body main.app-shell>aside.sidebar>.abyss-utility-links{gap:4px!important;margin:4px 3px 5px!important}
 html body main.app-shell>aside.sidebar>.abyss-utility-links a{min-height:29px!important;padding:4px 3px!important;font-size:9px!important}
 html body main.app-shell>aside.sidebar>.side-caption{margin:3px 0 2px!important;font-size:10px!important}
 html body main.app-shell>aside.sidebar>.sidebar-account-badge{min-height:42px!important;margin-top:3px!important;padding:5px 7px!important}
 html body main.app-shell>aside.sidebar>.sidebar-quick-actions{margin-top:3px!important;padding-top:4px!important;gap:4px!important}
 html body main.app-shell>aside.sidebar>.sidebar-quick-actions button{min-height:29px!important;padding:4px!important;font-size:9.5px!important}
 html body main.app-shell>aside.sidebar>.sidebar-maker{margin-top:3px!important;padding:4px 6px calc(4px + env(safe-area-inset-bottom))!important;font-size:9px!important}
}
@media(min-width:851px){
 html body main.app-shell>aside.sidebar{
  position:fixed!important;top:0!important;right:auto!important;left:0!important;bottom:0!important;
  transform:none!important;visibility:visible!important;pointer-events:auto!important
 }
 html body main.app-shell>#abyssMenuShade{display:none!important}
}
/* Keep light themes soft, warm/cool-neutral, and readable without glaring white surfaces. */
html[data-abyss-theme="angel"]{
 --ab-bg:#e9e5dc!important;--ab-panel:rgba(246,243,235,.985)!important;
 --ab-line:rgba(91,72,39,.27)!important;--ab-accent:#70572d!important;
 --ab-accent-hi:#41372a!important;--ab-text:#332e25!important;--ab-muted:#625a4d!important;
 --ab-glass:rgba(102,81,44,.065)!important;--ab-glow:rgba(145,116,60,.055)!important;
 --ab-input:#f8f6ef!important;color-scheme:light
}
html[data-abyss-theme="paper"]{
 --ab-bg:#e6e9ec!important;--ab-panel:rgba(245,247,248,.99)!important;
 --ab-line:rgba(54,66,79,.22)!important;--ab-accent:#4f6171!important;
 --ab-accent-hi:#344453!important;--ab-text:#252e37!important;--ab-muted:#56616d!important;
 --ab-glass:rgba(58,73,88,.045)!important;--ab-glow:rgba(91,106,122,.045)!important;
 --ab-input:#f7f8f9!important;color-scheme:light
}
/* Telegram sales-bot forms and actions: one readable flow across phone and tablet widths. */
#salesBotCard #salesBotActionBar{
 display:flex!important;align-items:center!important;flex-wrap:wrap!important;gap:8px!important;
 margin:12px 0 18px!important;padding:9px!important;border:1px solid var(--ab-line)!important;
 border-radius:13px!important;background:var(--ab-glass)!important
}
#salesBotCard #salesBotActionBar button{flex:0 0 auto!important;width:auto!important;min-width:170px!important;min-height:46px!important;margin:0!important;white-space:normal!important}
#salesBotCard #salesBotActionStatus{flex:1 1 100%!important;width:auto!important;min-height:20px!important}
#salesBotCard #salesBotDisplayName{width:100%!important;min-width:0!important;text-align:start!important;unicode-bidi:plaintext!important}
#salesBotCard{width:100%!important;max-width:100%!important;min-width:0!important;overflow:visible!important}
#salesBotCard .sales-bot-guide,#salesBotCard .sales-bot-panel-section,#salesBotCard .sales-bot-role-group,
#salesBotCard .sales-bot-stat,#salesBotCard .sales-bot-plan,#salesBotCard .sales-bot-payment-row{min-width:0!important;max-width:100%!important}
#salesBotCard .sales-bot-panel-section{overflow:visible!important}
#salesBotCard .fields.sales-bot-fields,#salesBotCard .fields.sales-bot-copy-fields{min-width:0!important;max-width:100%!important}
#salesBotCard label.field{display:grid!important;grid-template-columns:minmax(0,1fr)!important;align-content:start!important;gap:6px!important;min-width:0!important;max-width:100%!important;margin:0!important}
#salesBotCard label.field>span{display:block!important;min-width:0!important;line-height:1.6!important}
#salesBotCard label.field>small{display:block!important;min-width:0!important;line-height:1.7!important;overflow-wrap:anywhere!important}
#salesBotCard input,#salesBotCard textarea,#salesBotCard select{box-sizing:border-box!important;max-width:100%!important;min-width:0!important;font-size:13px!important;line-height:1.7!important}
#salesBotCard button{
 box-sizing:border-box!important;min-width:0!important;max-width:100%!important;
 min-height:56px!important;height:auto!important;transform:none!important;zoom:1!important;
 padding:11px 13px!important;border-radius:11px!important;font-size:13px!important;font-weight:700!important;
 line-height:1.45!important;white-space:normal!important;overflow-wrap:anywhere!important
}
#salesBotCard #salesBotActionBar button.sales-bot-test-button,#salesBotCard .sales-bot-refresh-payments{
 background:linear-gradient(145deg,rgba(120,126,136,.22),rgba(55,59,66,.16))!important;
 color:var(--ab-text)!important;border:1px solid var(--ab-accent)!important;
 box-shadow:inset 0 1px 0 rgba(255,255,255,.08),0 3px 12px rgba(0,0,0,.16)!important
}
#salesBotCard #salesBotActionBar button.sales-bot-save-button,#salesBotCard .sales-bot-add-plan{
 background:linear-gradient(145deg,var(--ab-accent-hi),var(--ab-accent))!important;
 color:var(--ab-bg)!important;border:1px solid var(--ab-accent-hi)!important;
 box-shadow:inset 0 1px 0 rgba(255,255,255,.16),0 4px 14px rgba(0,0,0,.22)!important
}
#salesBotCard .sales-bot-plan .sales-plan-delete{background:rgba(115,43,43,.16)!important;color:#e6aaaa!important;border:1px solid rgba(190,92,92,.62)!important}
#salesBotCard #salesBotActionBar button:focus-visible,#salesBotCard .sales-bot-plan-actions button:focus-visible,
#salesBotCard .sales-bot-payment-actions button:focus-visible{outline:2px solid var(--ab-accent-hi)!important;outline-offset:3px!important}
#salesBotCard .sales-bot-plan-actions,#salesBotCard .sales-bot-payment-actions{
 display:flex!important;align-items:center!important;justify-content:flex-start!important;gap:8px!important;flex-wrap:wrap!important;min-width:0!important
}
#salesBotCard .sales-bot-plan-actions button,#salesBotCard .sales-bot-payment-actions button{min-width:190px!important}
@media(max-width:850px){
 #salesBotCard .fields.sales-bot-fields,#salesBotCard .fields.sales-bot-copy-fields{
  display:grid!important;grid-template-columns:minmax(0,1fr)!important;grid-auto-flow:row!important;gap:12px!important;width:100%!important
 }
 #salesBotCard .sales-bot-fields .sales-bot-payment-field,#salesBotCard .sales-bot-copy-fields .sales-bot-payment-field{grid-column:1!important}
 #salesBotCard .sales-bot-role-groups{display:grid!important;grid-template-columns:minmax(0,1fr)!important;gap:10px!important}
 #salesBotCard .sales-bot-role-group{width:100%!important;padding:11px!important}
 #salesBotCard .sales-bot-summary{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:8px!important}
 #salesBotCard .sales-bot-plan{grid-template-columns:minmax(0,1fr)!important;gap:10px!important}
 #salesBotCard .sales-bot-plan .sales-plan-delete{grid-column:1!important;width:100%!important}
 #salesBotCard .sales-bot-payment-row{grid-template-columns:minmax(0,1fr)!important;gap:7px!important}
 #salesBotCard .sales-bot-payment-row .sales-bot-payment-state{grid-column:1!important}
 #salesBotCard #salesBotActionBar{display:grid!important;grid-template-columns:minmax(0,1fr)!important;gap:9px!important;padding:10px!important;align-items:stretch!important}
 #salesBotCard #salesBotActionBar button{display:flex!important;width:100%!important;min-width:0!important;min-height:56px!important;height:auto!important;align-items:center!important;justify-content:center!important;text-align:center!important;font-size:13px!important;padding:12px 13px!important}
 #salesBotCard #salesBotActionStatus{grid-column:1!important;min-width:0!important;text-align:center!important}
 #salesBotCard .sales-bot-plan-actions,#salesBotCard .sales-bot-payment-actions{display:grid!important;grid-template-columns:minmax(0,1fr)!important;width:100%!important}
 #salesBotCard .sales-bot-plan-actions button,#salesBotCard .sales-bot-payment-actions button{width:100%!important;min-width:0!important;min-height:54px!important;height:auto!important}
 #salesBotCard .sales-bot-guide,#salesBotCard .sales-bot-panel-section{padding:12px!important;gap:10px!important;margin:10px 0 14px!important}
 #salesBotCard .sales-bot-steps li{padding:10px!important}
 #salesBotCard .sales-bot-plan input,#salesBotCard .sales-bot-plan select,
 #salesBotCard .sales-bot-role-group input,#salesBotCard .sales-bot-role-group textarea{width:100%!important}
}
@media(max-width:380px){
 #salesBotCard .sales-bot-summary{grid-template-columns:minmax(0,1fr)!important}
 #salesBotCard .sales-bot-guide,#salesBotCard .sales-bot-panel-section{padding:10px!important}
 #salesBotCard #salesBotActionBar button{font-size:12px!important}
}
</style>"""


ABYSS_DRAWER_SCROLL_CSS = r"""<style id="void-drawer-scroll-fix">
/* App-shell sidebar: a fixed brand/header and one independent, non-nested scroll surface. */
html body main.app-shell>aside.sidebar{
 display:flex!important;flex-direction:column!important;align-items:stretch!important;
 box-sizing:border-box!important;height:100vh!important;height:100dvh!important;
 min-height:0!important;max-height:100dvh!important;overflow:hidden!important;
 overscroll-behavior:none!important
}
html body main.app-shell>aside.sidebar>.side-brand{
 position:relative!important;top:auto!important;inset:auto!important;z-index:2!important;
 display:flex!important;align-items:center!important;justify-content:space-between!important;
 flex:0 0 auto!important;min-width:0!important;min-height:56px!important;
 margin:0 0 6px!important;padding:9px 34px 10px 9px!important;
 background:none!important;background-image:none!important;border:0!important;box-shadow:none!important;
 -webkit-backdrop-filter:none!important;backdrop-filter:none!important
}
/* This is the only scroll container inside the sidebar. It starts below the header. */
html body main.app-shell>aside.sidebar>.sidebar-scroll-content{
 position:relative!important;display:flex!important;flex:1 1 auto!important;flex-direction:column!important;
 align-items:stretch!important;min-width:0!important;min-height:0!important;width:100%!important;
 height:auto!important;max-height:none!important;overflow-x:hidden!important;overflow-y:auto!important;
 padding:0 0 max(10px,env(safe-area-inset-bottom))!important;
 overscroll-behavior-y:contain!important;-webkit-overflow-scrolling:touch!important;
 touch-action:pan-y!important;scrollbar-width:thin!important;
 scrollbar-color:color-mix(in srgb,var(--ab-muted) 38%,transparent) transparent!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content::-webkit-scrollbar{width:5px}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content::-webkit-scrollbar-track{background:transparent}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content::-webkit-scrollbar-thumb{
 background:color-mix(in srgb,var(--ab-muted) 36%,transparent);border-radius:8px
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-caption{
 display:block!important;position:relative!important;flex:0 0 auto!important;
 min-width:0!important;margin:6px 0 4px!important;padding:3px 5px!important;
 line-height:1.5!important;white-space:normal!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav{
 display:flex!important;flex:0 0 auto!important;flex-direction:column!important;align-items:stretch!important;
 min-width:0!important;min-height:0!important;width:100%!important;height:auto!important;max-height:none!important;
 overflow:visible!important;overscroll-behavior:unset!important;touch-action:auto!important;
 gap:3px!important;margin:0!important;padding:2px 0 8px!important;scrollbar-width:none!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item{
 display:flex!important;flex:0 0 auto!important;align-items:center!important;justify-content:flex-start!important;
 box-sizing:border-box!important;position:relative!important;min-width:0!important;width:100%!important;
 min-height:40px!important;height:auto!important;margin:0!important;padding:9px 10px!important;
 gap:9px!important;transform:none!important;text-align:right!important;
 direction:rtl!important;white-space:normal!important;overflow-wrap:anywhere!important;word-break:normal!important;
 line-height:1.45!important;font-size:12px!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item>.nav-icon{
 display:inline-flex!important;flex:0 0 18px!important;width:18px!important;height:18px!important;
 align-items:center!important;justify-content:center!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item>.nav-icon svg{
 display:block!important;width:18px!important;height:18px!important;max-width:100%!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links{
 display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;
 flex:0 0 auto!important;align-items:stretch!important;justify-content:stretch!important;
 min-width:0!important;gap:5px!important;margin:8px 3px 8px!important;padding:0!important;
 position:relative!important;inset:auto!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links a{
 display:flex!important;flex:0 0 auto!important;align-items:center!important;justify-content:center!important;
 min-width:0!important;max-width:100%!important;min-height:34px!important;height:auto!important;
 margin:0!important;padding:6px 6px!important;text-align:center!important;
 white-space:normal!important;overflow-wrap:anywhere!important;word-break:normal!important;
 font-size:10px!important;line-height:1.35!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links a:last-child{
 grid-column:1/-1!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-caption,
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-caption{
 flex:0 0 auto!important;min-width:0!important;margin:8px 3px 3px!important;padding:3px 2px!important;
 line-height:1.4!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-badge{
 display:flex!important;flex:0 0 auto!important;align-items:center!important;min-width:0!important;
 margin:3px 3px 0!important;padding:7px 8px!important;min-height:46px!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-actions{
 display:grid!important;flex:0 0 auto!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;
 align-items:stretch!important;min-width:0!important;gap:5px!important;
 margin:4px 3px 0!important;padding:7px 0 0!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-actions button{
 display:flex!important;align-items:center!important;justify-content:center!important;
 box-sizing:border-box!important;min-width:0!important;max-width:100%!important;min-height:36px!important;
 height:auto!important;margin:0!important;padding:7px 5px!important;text-align:center!important;
 white-space:normal!important;overflow-wrap:anywhere!important;font-size:10.5px!important;line-height:1.35!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-actions button[data-i18n="changePassword"]{
 grid-column:1/-1!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-maker{
 display:block!important;flex:0 0 auto!important;min-width:0!important;
 margin:8px 3px 2px!important;padding:8px 7px!important;
 text-align:center!important;line-height:1.45!important;font-size:9.5px!important
}
@media(min-width:701px){
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-caption.side-caption-top{display:none!important}
}
@media(max-width:850px){
 html,html body{min-height:100%!important;height:auto!important;overflow-x:hidden!important;overflow-y:auto!important}
 html body main.app-shell{display:block!important;grid-template-columns:minmax(0,1fr)!important;
  min-height:100dvh!important;height:auto!important;width:100%!important;max-width:100%!important;
  min-width:0!important;margin:0!important;overflow:visible!important}
 html body main.app-shell>aside.sidebar{
  position:fixed!important;top:0!important;right:0!important;left:auto!important;bottom:0!important;
  z-index:10030!important;width:min(320px,88vw)!important;max-width:88vw!important;
  height:100vh!important;height:100dvh!important;min-height:0!important;max-height:100dvh!important;
  overflow:hidden!important;transform:translateX(105%)!important;
  visibility:hidden!important;pointer-events:none!important;transition:transform .2s ease,visibility .2s ease!important;
  box-shadow:-18px 0 55px rgba(0,0,0,.26)!important;
  background:linear-gradient(180deg,var(--ab-panel),var(--ab-bg))!important;
  padding:env(safe-area-inset-top) 12px env(safe-area-inset-bottom)!important
 }
 html body.abyss-menu-open main.app-shell>aside.sidebar{
  z-index:10030!important;transform:translateX(0)!important;visibility:visible!important;pointer-events:auto!important
 }
 html body:not(.abyss-menu-open) main.app-shell>aside.sidebar{
  transform:translateX(105%)!important;visibility:hidden!important;pointer-events:none!important
 }
 html body main.app-shell>aside.sidebar>.side-brand{
  min-height:52px!important;margin:0 0 5px!important;padding:7px 34px 8px 9px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content{
  flex:1 1 0%!important;min-height:0!important;overflow-x:hidden!important;overflow-y:auto!important;padding-top:8px!important;scroll-snap-type:none!important;scroll-padding-block:0!important;scroll-behavior:auto!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-caption.side-caption-top{
  display:block!important;position:relative!important;top:auto!important;transform:none!important;margin:0 0 5px!important;padding:4px 5px!important;line-height:1.5!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item{
  min-height:38px!important;padding:8px 9px!important;font-size:11.5px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links{
  grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:4px!important;margin:6px 3px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links a{
  min-height:32px!important;padding:5px 4px!important;font-size:10px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-badge{
  min-height:42px!important;padding:6px 7px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-actions{
  gap:4px!important;margin-top:4px!important;padding-top:5px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-actions button{
  min-height:33px!important;padding:5px!important;font-size:10px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-maker{
  margin-top:6px!important;padding:7px 6px!important;font-size:9px!important
 }
 html body.abyss-menu-open{overflow:hidden!important;overscroll-behavior:none!important}
 html body main.app-shell>#abyssMenuShade{display:block!important;position:fixed!important;inset:0!important;z-index:10020!important}
 html body main.app-shell>#menuToggle{
  position:fixed!important;top:max(8px,env(safe-area-inset-top))!important;
  right:max(6px,env(safe-area-inset-right))!important;left:auto!important;bottom:auto!important;
  z-index:10021!important;display:inline-flex!important;align-items:center!important;justify-content:center!important;
  width:42px!important;min-width:42px!important;height:42px!important;min-height:42px!important;
  margin:0!important;padding:0!important
 }
 html body.abyss-menu-open main.app-shell>#menuToggle{
  visibility:hidden!important;opacity:0!important;pointer-events:none!important
 }
}
@media(max-width:850px) and (max-height:680px){
 html body main.app-shell>aside.sidebar>.side-brand{min-height:46px!important;margin-bottom:3px!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-caption{
  margin:3px 0 2px!important;padding:2px 4px!important;font-size:9.5px!important;line-height:1.25!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav{
  gap:2px!important;padding:2px 0 5px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item{
  min-height:33px!important;padding:5px 7px!important;font-size:10.5px!important;line-height:1.3!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links{
  gap:3px!important;margin:4px 3px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links a{
  min-height:28px!important;padding:4px 3px!important;font-size:9px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-badge{
  min-height:36px!important;padding:4px 6px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-actions{
  margin-top:3px!important;padding-top:4px!important;gap:3px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-actions button{
  min-height:28px!important;padding:4px!important;font-size:9px!important;line-height:1.2!important
 }
}
@media(max-width:850px) and (max-height:420px){
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content{padding-bottom:0!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-maker{
  margin:0 3px!important;padding:3px 6px!important;line-height:1.3!important
 }
}
@media(min-width:851px){
 html body main.app-shell{display:grid!important;min-height:100dvh!important}
 html body main.app-shell>aside.sidebar{
  position:fixed!important;top:0!important;right:auto!important;left:0!important;bottom:0!important;
  height:100vh!important;height:100dvh!important;min-height:0!important;max-height:100dvh!important;
  width:258px!important;overflow:hidden!important;transform:none!important;
  visibility:visible!important;pointer-events:auto!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content{
  flex:1 1 auto!important;min-height:0!important;overflow-x:hidden!important;overflow-y:auto!important
 }
 html body main.app-shell>#menuToggle,html body main.app-shell>#abyssMenuShade{display:none!important}
}
@media(min-width:851px) and (max-width:1150px){
 html body main.app-shell{grid-template-columns:190px minmax(0,1fr)!important}
 html body main.app-shell>aside.sidebar{width:190px!important}
 html body main.app-shell>.workspace{min-width:0!important;width:100%!important;max-width:none!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item{
  padding-inline:7px!important;font-size:10.5px!important;gap:6px!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links{
  grid-template-columns:repeat(2,minmax(0,1fr))!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links a{
  font-size:9px!important;padding-inline:3px!important
 }
}
/* Do not snap section starts against the scrollport edge: it can shift the
   first label underneath the fixed brand and leave it visibly sliced. */
html body main.app-shell>aside.sidebar>.sidebar-scroll-content{
 scroll-snap-type:none!important;scroll-padding-block:0!important;scroll-behavior:auto!important
}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>*{
 scroll-snap-align:none!important;scroll-margin-block:0!important
}
@media(prefers-reduced-motion:reduce){
 html body main.app-shell>aside.sidebar,html body main.app-shell>aside.sidebar>.sidebar-scroll-content{
  scroll-behavior:auto!important;-webkit-overflow-scrolling:auto!important
 }
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content{scroll-snap-type:none!important}
 html body main.app-shell>aside.sidebar{transition:none!important}
}
</style>"""



LOGIN = LOGIN.replace("<style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head>", ABYSS_THEME_CSS + ABYSS_THEME_POLISH_CSS + ABYSS_LAYOUT_REPAIR_CSS + "<style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head>").replace("</body>", ABYSS_THEME_JS + ABYSS_LAYOUT_REPAIR_JS + ABYSS_FINAL_LAYOUT_CSS + ABYSS_TOUCH_RESPONSIVE_CSS + ABYSS_TOUCH_RESPONSIVE_JS + ABYSS_LOGIN_RESPONSIVE_CSS + ABYSS_THEME_ACCESSIBILITY_CSS + ABYSS_FINAL_REVIEW_CSS + "</body>")
ABYSS_SIDEBAR_FINAL_CSS = r"""<style id="void-sidebar-final-layout">
html body main.app-shell>aside.sidebar{display:flex!important;flex-direction:column!important;box-sizing:border-box!important;overflow:hidden!important;min-height:100dvh!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content{display:flex!important;flex:1 1 auto!important;flex-direction:column!important;align-items:stretch!important;min-width:0!important;min-height:0!important;overflow-x:hidden!important;overflow-y:auto!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav{display:flex!important;flex:0 0 auto!important;flex-direction:column!important;align-items:stretch!important;gap:5px!important;width:100%!important;min-width:0!important;overflow:visible!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item{display:flex!important;flex:0 0 auto!important;align-items:center!important;justify-content:flex-start!important;box-sizing:border-box!important;width:100%!important;min-width:0!important;min-height:40px!important;height:auto!important;margin:0!important;padding:8px 10px!important;gap:10px!important;direction:rtl!important;text-align:right!important;white-space:normal!important;overflow-wrap:anywhere!important;word-break:normal!important;font-family:'Vazirmatn',Tahoma,system-ui,sans-serif!important;font-size:12.5px!important;font-weight:550!important;line-height:1.5!important;transform:none!important;backdrop-filter:none!important;-webkit-backdrop-filter:none!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item>.nav-icon{display:inline-flex!important;flex:0 0 20px!important;align-items:center!important;justify-content:center!important;width:20px!important;height:20px!important;min-width:20px!important;line-height:1!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item>.nav-icon svg{display:block!important;width:18px!important;height:18px!important;max-width:18px!important;max-height:18px!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item>.nav-label{display:block!important;flex:1 1 auto!important;min-width:0!important;width:auto!important;font:inherit!important;line-height:inherit!important;text-align:right!important;white-space:normal!important;overflow-wrap:anywhere!important;word-break:normal!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item:hover,html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item.active{transform:none!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-caption{flex:0 0 auto!important;font-family:'Vazirmatn',Tahoma,system-ui,sans-serif!important;font-size:10.5px!important;line-height:1.55!important;letter-spacing:0!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links a{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif!important;font-size:10.5px!important;line-height:1.4!important;min-height:34px!important;white-space:normal!important;overflow-wrap:anywhere!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-badge{display:flex!important;align-items:center!important;gap:9px!important;min-height:48px!important;font-family:'Vazirmatn',Tahoma,system-ui,sans-serif!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-badge b{display:block!important;max-width:100%!important;font-family:'Vazirmatn',Tahoma,system-ui,sans-serif!important;font-size:13px!important;font-weight:700!important;line-height:1.45!important;direction:ltr!important;unicode-bidi:isolate!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-badge small{display:block!important;font-family:'Vazirmatn',Tahoma,system-ui,sans-serif!important;font-size:11px!important;font-weight:400!important;line-height:1.5!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-actions button{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif!important;font-size:11px!important;font-weight:500!important;line-height:1.45!important;min-height:35px!important;white-space:normal!important;overflow-wrap:anywhere!important}
html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-maker{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif!important;font-size:10px!important;line-height:1.5!important}
#dashboardUsageCard>.dashboard-resource-gauges{margin:12px 0 13px!important;padding:13px!important;border:1px solid var(--ab-line)!important;border-radius:16px!important;background:linear-gradient(145deg,rgba(22,22,24,.88),rgba(8,8,9,.92))!important}
#dashboardUsageCard>.dashboard-resource-gauges .reference-page-head{display:flex!important;align-items:center!important;justify-content:space-between!important;gap:10px!important;flex-wrap:wrap!important;margin-bottom:12px!important}
#dashboardUsageCard>.dashboard-resource-gauges .section-title{font-size:13px!important;margin:0!important}
#dashboardUsageCard>.dashboard-resource-gauges .gauge-row{display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:12px!important;justify-items:center!important;margin:8px 0 2px!important}
#dashboardUsageCard>.dashboard-resource-gauges .gauge-item{display:grid!important;justify-items:center!important;gap:7px!important;min-width:0!important;text-align:center!important}
#dashboardUsageCard>.dashboard-resource-gauges .gauge-item small{font-size:10.5px!important;line-height:1.4!important;color:var(--ab-muted)!important}
#dashboardUsageCard>.dashboard-resource-gauges .gauge{--value:0;width:78px!important;height:78px!important;max-width:100%!important;border-radius:50%!important;display:grid!important;place-items:center!important;position:relative!important;background:conic-gradient(#c4c6cc calc(var(--value)*1%),#303034 0)!important;box-shadow:0 0 20px rgba(190,192,198,.06)!important}
#dashboardUsageCard>.dashboard-resource-gauges .gauge:before{content:""!important;position:absolute!important;inset:7px!important;border-radius:50%!important;background:#101012!important;border:1px solid rgba(190,192,198,.14)!important}
#dashboardUsageCard>.dashboard-resource-gauges .gauge span{position:relative!important;z-index:1!important;font-size:11px!important;font-weight:750!important;color:#eeeef0!important;direction:ltr!important;unicode-bidi:isolate!important;overflow-wrap:anywhere!important;text-align:center!important}
#dashboardUsageCard>.dashboard-live-extra{display:grid!important;grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:8px!important;width:100%!important;margin:9px 0 0!important}
#dashboardUsageCard>.dashboard-live-extra>.card{min-width:0!important;padding:10px!important}
#dashboardUsageCard>.dashboard-live-extra>.card>span{display:block!important;font-size:11px!important;line-height:1.5!important}
#dashboardUsageCard>.dashboard-live-extra .num{font-size:17px!important;line-height:1.4!important;overflow-wrap:anywhere!important}
@media(max-width:700px){
 #dashboardUsageCard>.dashboard-resource-gauges{padding:10px!important}
 #dashboardUsageCard>.dashboard-resource-gauges .gauge-row{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:12px 8px!important}
 #dashboardUsageCard>.dashboard-resource-gauges .gauge{width:70px!important;height:70px!important}
 #dashboardUsageCard>.dashboard-live-extra{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:6px!important}
 #dashboardUsageCard>.dashboard-live-extra>.card{padding:8px 6px!important}
 #dashboardUsageCard>.dashboard-live-extra>.card>span{font-size:9.5px!important}
 #dashboardUsageCard>.dashboard-live-extra .num{font-size:13px!important}
}
/* Keep every part of the drawer reachable on short landscape phones. */
@media(max-width:900px) and (max-height:500px){
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content{gap:4px!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav{gap:2px!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item{min-height:32px!important;padding:4px 8px!important;font-size:10.5px!important;line-height:1.25!important;gap:7px!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item>.nav-icon{width:17px!important;height:17px!important;min-width:17px!important;flex-basis:17px!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.side-nav>.nav-item>.nav-icon svg{width:15px!important;height:15px!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links{gap:4px!important;margin-top:2px!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.abyss-utility-links a{min-height:24px!important;padding:3px 5px!important;font-size:9px!important;line-height:1.25!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-caption,
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-caption{display:none!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-badge{min-height:38px!important;padding:4px 7px!important;gap:6px!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-badge b{font-size:11.5px!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-account-badge small{font-size:9px!important;line-height:1.25!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-actions{gap:4px!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-quick-actions button{min-height:27px!important;padding:3px 5px!important;font-size:9px!important;line-height:1.25!important}
 html body main.app-shell>aside.sidebar>.sidebar-scroll-content>.sidebar-maker{font-size:8.5px!important;line-height:1.25!important;margin-top:2px!important}
}
</style>"""
DASH = DASH.replace("<style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head>", ABYSS_THEME_CSS + ABYSS_THEME_POLISH_CSS + ABYSS_LAYOUT_REPAIR_CSS + "<style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head>").replace("</body>", ABYSS_THEME_JS + ABYSS_LAYOUT_REPAIR_JS + ABYSS_FINAL_LAYOUT_CSS + ABYSS_TOUCH_RESPONSIVE_CSS + ABYSS_UX_FINAL_CSS + ABYSS_TOUCH_RESPONSIVE_JS + ABYSS_THEME_ACCESSIBILITY_CSS + ABYSS_FINAL_REVIEW_CSS + ABYSS_DRAWER_SCROLL_CSS + ABYSS_SIDEBAR_FINAL_CSS + '</body>')

PWA_HEAD = '<meta name="theme-color" content="#050505"><link rel="manifest" href="/site.webmanifest"><link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="apple-touch-icon" href="/brand/abyss-tunnel-logo.jpg">'
PWA_BOOT = '<script>if("serviceWorker" in navigator){window.addEventListener("load",()=>navigator.serviceWorker.register("/service-worker.js",{scope:"/"}).catch(()=>{}))}</script>'
DASH = DASH.replace("</head>",PWA_HEAD+"</head>",1).replace("</body>",PWA_BOOT+"</body>",1)
LOGIN = LOGIN.replace("</head>",PWA_HEAD+"</head>",1).replace("</body>",PWA_BOOT+"</body>",1)

@app.get("/dashboard.js",response_class=PlainTextResponse)
async def dashboard_js():
    return PlainTextResponse(DASH_JS,media_type="application/javascript",headers={"Cache-Control":"no-store"})

LOGO_PATH = Path(__file__).with_name("abyss-tunnel-logo.jpg")
@app.get("/brand/abyss-tunnel-logo.jpg",include_in_schema=False)
async def abyss_brand_logo():
    return FileResponse(LOGO_PATH,media_type="image/jpeg",headers={"Cache-Control":"public, max-age=86400"})
@app.get("/favicon.svg",include_in_schema=False)
async def pwa_favicon():
    return FileResponse(Path(__file__).with_name("favicon.svg"),media_type="image/svg+xml",headers={"Cache-Control":"public, max-age=86400"})

@app.get("/site.webmanifest",include_in_schema=False)
async def pwa_manifest():
    return FileResponse(Path(__file__).with_name("site.webmanifest"),media_type="application/manifest+json",headers={"Cache-Control":"public, max-age=3600"})

@app.get("/service-worker.js",include_in_schema=False)
async def pwa_service_worker():
    return FileResponse(Path(__file__).with_name("service-worker.js"),media_type="application/javascript",headers={"Cache-Control":"no-cache","Service-Worker-Allowed":"/"})


@app.get("/",response_class=HTMLResponse)
async def home(r:Request):
    if r.session.get("admin") is True or r.session.get("reseller_id"):
        return HTMLResponse(inject_support_links(DASH),headers={"Cache-Control":"no-store, max-age=0","Pragma":"no-cache","Vary":"Cookie"})
    return RedirectResponse("/login",303,headers={"Cache-Control":"no-store, max-age=0","Pragma":"no-cache","Vary":"Cookie"})
@app.get("/login",response_class=HTMLResponse)
async def login_page(r:Request):
    t=secrets.token_urlsafe(24); r.session["login_csrf"]=t
    return HTMLResponse(inject_support_links(LOGIN.replace("{{ERROR}}","").replace("{{CSRF}}",t)))
@app.post("/login")
async def login(r:Request,username:str=Form(...),password:str=Form(...)):
    f=await r.form(); a=str(f.get("csrf_token","")); b=str(r.session.get("login_csrf",""))
    if not a or not b or not hmac.compare_digest(a,b):
        token=secrets.token_urlsafe(24); r.session["login_csrf"]=token
        return HTMLResponse(LOGIN.replace("{{ERROR}}","نشست منقضی شده؛ دوباره تلاش کن.").replace("{{CSRF}}",token),status_code=403)
    ip=r.client.host if r.client else "unknown"
    if not rate_check(r,"login:"+ip):
        token=secrets.token_urlsafe(24); r.session["login_csrf"]=token
        return HTMLResponse(LOGIN.replace("{{ERROR}}","تلاش‌های زیادی انجام شده؛ پنج دقیقه صبر کن.").replace("{{CSRF}}",token),status_code=429)
    if len(username)>64 or len(password)>256:
        row=None; account_type="admin"
    else:
        with db() as c:
            row=c.execute("SELECT id,username,password_hash,role,enabled,password_changed_at FROM panel_admins WHERE username=?",(username.strip(),)).fetchone()
            account_type="admin"
            if not row:
                row=c.execute("SELECT id,password_hash,enabled FROM resellers WHERE username=?",(username.strip(),)).fetchone()
                account_type="reseller"
    if not row or not row["enabled"] or not verify_password(password,row["password_hash"]):
        event("WARNING","Rejected administrator sign-in attempt.")
        token=secrets.token_urlsafe(24); r.session["login_csrf"]=token
        return HTMLResponse(LOGIN.replace("{{ERROR}}","نام کاربری یا رمز عبور اشتباه است.").replace("{{CSRF}}",token),status_code=401)
    r.session.clear(); r.session["csrf"]=secrets.token_urlsafe(32); r.session["remember_me"]=str(f.get("remember_me","")).strip().lower() in {"on","true","1","yes"}
    if account_type=="admin":
        r.session["admin"]=True; r.session["admin_id"]=row["id"]; r.session["admin_username"]=row["username"]; r.session["admin_role"]=row["role"]; r.session["admin_password_changed_at"]=row["password_changed_at"]
        event("INFO",f"Administrator signed in as {row['username']} ({row['role']}).")
    else:
        r.session["reseller_id"]=row["id"]; event("INFO",f"Reseller {username!r} signed in.")
    return RedirectResponse("/",303)
@app.get("/logout")
async def logout(r:Request): r.session.clear(); return RedirectResponse("/login",303)
@app.get("/api/overview")
async def overview(r:Request):
    require_admin(r); owner=owner_id_for(r)
    with db() as c:
        if owner is None:
            total=c.execute("SELECT COUNT(*) n FROM clients").fetchone()["n"]; active=c.execute("SELECT COUNT(*) n FROM clients WHERE enabled=1").fetchone()["n"]
            children=[dict(x) for x in c.execute("SELECT id,username,quota_bytes,enabled,created_at,parent_id FROM resellers ORDER BY created_at DESC")]
        else:
            total=c.execute("SELECT COUNT(*) n FROM clients WHERE owner_id=?",(owner,)).fetchone()["n"]; active=c.execute("SELECT COUNT(*) n FROM clients WHERE owner_id=? AND enabled=1",(owner,)).fetchone()["n"]
            children=[dict(x) for x in c.execute("SELECT id,username,quota_bytes,enabled,created_at,parent_id FROM resellers WHERE parent_id=? ORDER BY created_at DESC",(owner,))]
        events=[dict(x) for x in c.execute("SELECT at,level,message FROM events ORDER BY id DESC LIMIT 8")] if owner is None else []
    for child in children:
        child["allocated_bytes"]=reseller_allocated_for(child["id"])
        child["remaining_bytes"]=child["quota_bytes"]-child["allocated_bytes"]
    remaining=None if owner is None else reseller_remaining(owner)
    return {"csrf":r.session.get("csrf",""),"role":"root" if is_root(r) else ("reseller" if not r.session.get("admin") else r.session.get("admin_role","admin")),"user":{"username":r.session.get("admin_username", "reseller" if not r.session.get("admin") else "admin"),"role":r.session.get("admin_role","owner") if r.session.get("admin") else "reseller"},"remaining_bytes":remaining,"total":total,"active":active,"clients":get_clients(owner_id=owner,scoped=owner is not None),"resellers":children,"events":events,"xray":{"installed":Path(XRAY_BIN).exists(),"running":bool(xray_proc and xray_proc.poll() is None)}}

def telegram_support_prompt_key(r:Request):
    require_admin(r)
    if r.session.get("admin") is True:
        account_type="admin"
        account_id=str(r.session.get("admin_id","owner-admin"))
    else:
        account_type="reseller"
        account_id=str(r.session.get("reseller_id",""))
    if not account_id:
        raise HTTPException(401,"Authentication required")
    return f"telegram_support_prompt_decision:{account_type}:{account_id}"

@app.get("/api/telegram-support-prompt")
async def telegram_support_prompt(r:Request):
    key=telegram_support_prompt_key(r)
    with db() as c:
        dismissed=c.execute("SELECT value FROM settings WHERE key=?",(key,)).fetchone()
        # Preserve the previous global dismissal for the owner account only.
        if dismissed is None and is_root(r):
            dismissed=c.execute("SELECT value FROM settings WHERE key='telegram_support_prompt_decision'").fetchone()
    return {"show":dismissed is None}

@app.post("/api/telegram-support-prompt")
async def dismiss_telegram_support_prompt(r:Request):
    key=telegram_support_prompt_key(r)
    require_csrf(r,allow_viewer=True)
    body=await r.json()
    decision=body.get("decision") if isinstance(body,dict) else None
    if decision not in ("joined","skipped"):
        raise HTTPException(422,"decision must be joined or skipped")
    with db() as c:
        c.execute(
            "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",
            (key,decision),
        )
    return {"dismissed":True}

@app.get("/api/settings")
async def read_settings(r:Request):
    require_admin(r)
    flags=get_profile_flags()
    return {"profiles":[{"key":p["key"],"label":p["label"],"enabled":flags[p["key"]],
        "protocol":p.get("protocol","vless"),"network":p.get("network","—"),
        "path":p.get("path","—"),"mode":p.get("mode"),"port":p.get("port"),
        "experimental":bool(p.get("experimental",False))} for p in PROFILES]}

@app.patch("/api/settings/profiles")
async def update_profile_settings(r:Request):
    require_role(r,"owner","admin"); require_csrf(r); body=await r.json()
    if not isinstance(body,dict) or not body or set(body)-{"profiles"}:
        raise HTTPException(422,"Provide profile flags only")
    profiles=body.get("profiles",{}); keys={p["key"] for p in PROFILES}
    if not isinstance(profiles,dict) or set(profiles)-keys or any(not isinstance(v,bool) for v in profiles.values()):
        raise HTTPException(422,"profiles must contain supported profile keys and boolean values")
    if not profiles: raise HTTPException(422,"No profile setting was provided")
    current=get_profile_flags(); updated={**current,**profiles}
    if not any(updated.values()): raise HTTPException(422,"At least one connection profile must remain enabled")
    previous={}
    with db() as c:
        for key,value in profiles.items():
            setting="profile:"+key; row=c.execute("SELECT value FROM settings WHERE key=?",(setting,)).fetchone()
            previous[setting]=row["value"] if row else None
            c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(setting,"1" if value else "0"))
    try: await start_xray()
    except Exception as e:
        with db() as c:
            for setting,value in previous.items():
                if value is None: c.execute("DELETE FROM settings WHERE key=?",(setting,))
                else: c.execute("UPDATE settings SET value=? WHERE key=?",(value,setting))
        try: await start_xray()
        except Exception as restore_error: event("ERROR",f"Xray recovery after failed profile update also failed: {restore_error}")
        event("ERROR",f"Profile update rolled back because Xray update failed: {e}")
        raise HTTPException(503,"Profile settings were not saved because Xray could not apply the configuration")
    event("INFO","Updated enabled connection profiles.")
    flags=get_profile_flags()
    return {"profiles":[{"key":p["key"],"label":p["label"],"enabled":flags[p["key"]],
        "protocol":p.get("protocol","vless"),"network":p.get("network","—"),
        "path":p.get("path","—"),"mode":p.get("mode"),"port":p.get("port"),
        "experimental":bool(p.get("experimental",False))} for p in PROFILES]}

@app.post("/api/clients")
async def create_client(r:Request):
    require_admin(r); require_csrf(r); b=await r.json(); name=valid_name(b.get("name")); note=b.get("note","")
    if not isinstance(note,str) or len(note)>300: raise HTTPException(422,"Note must be at most 300 characters")
    days=b.get("duration_days"); quota=b.get("quota_gb"); selected_profiles=b.get("profiles")
    known_profiles={p["key"] for p in PROFILES}
    if selected_profiles is not None and (not isinstance(selected_profiles,list) or not selected_profiles or any(not isinstance(k,str) or k not in known_profiles for k in selected_profiles) or len(set(selected_profiles))!=len(selected_profiles)):
        raise HTTPException(422,"profiles must be a non-empty list of supported profile keys")
    profile_keys=json.dumps(selected_profiles,separators=(",",":")) if selected_profiles is not None else None
    if days is not None and (not isinstance(days,(int,float)) or isinstance(days,bool) or not float(days).is_integer() or days<1 or days>3650): raise HTTPException(422,"duration_days must be a whole number from 1 to 3650")
    if quota is not None and (not isinstance(quota,(int,float)) or isinstance(quota,bool) or not 1<=quota<=100000): raise HTTPException(422,"quota_gb must be 1–100000")
    expires=(datetime.now(timezone.utc)+timedelta(days=int(days))).isoformat(timespec="seconds") if days is not None else None
    owner=owner_id_for(r); quota_bytes=int(float(quota)*1024**3) if quota is not None else None
    if owner is not None and quota_bytes is None:
        raise HTTPException(422,"Resellers must assign a finite quota to every client")
    cid,uid,token=str(uuid.uuid4()),str(uuid.uuid4()),secrets.token_urlsafe(32)
    with db() as c:
        # Serialize reseller quota allocation with the client insert.
        c.execute("BEGIN IMMEDIATE")
        if owner is not None:
            assert_reseller_chain_enabled(c,owner)
            parent=c.execute("SELECT quota_bytes FROM resellers WHERE id=?",(owner,)).fetchone()
            allocated=reseller_allocated(c,owner)
            if quota_bytes>int(parent["quota_bytes"])-allocated:
                raise HTTPException(422,"Client quota exceeds your remaining allocation")
        c.execute("INSERT INTO clients(id,name,client_uuid,sub_token,enabled,created_at,note,expires_at,quota_bytes,used_bytes,owner_id,profile_keys) VALUES(?,?,?,?,1,?,?,?,?,0,?,?)",(cid,name,uid,token,utc_now(),note.strip(),expires,quota_bytes,owner,profile_keys))
    try:
        await start_xray()
    except Exception as e:
        # Do not leave a client marked active when Xray rejected its config.
        with db() as c: c.execute("DELETE FROM clients WHERE id=?",(cid,))
        try: await start_xray()
        except Exception as restore_error: event("ERROR",f"Xray recovery after failed client creation also failed: {restore_error}")
        event("ERROR",f"Client creation rolled back because Xray update failed: {e}")
        raise HTTPException(503,"Client was not created because Xray could not apply the configuration")
    event("INFO",f"Created client {name!r} ({cid[:8]})."); return {"id":cid,"name":name,"enabled":True}
@app.patch("/api/clients/{cid}")
async def update_client(cid:str,r:Request):
    require_admin(r); require_csrf(r); require_client_access(r,cid); b=await r.json()
    allowed={"enabled","name","note","duration_days","quota_gb","profiles"}
    if not isinstance(b,dict) or not b or set(b)-allowed: raise HTTPException(422,"Provide supported client fields only")
    if "enabled" in b and not isinstance(b["enabled"],bool): raise HTTPException(422,"enabled must be true or false")
    if "name" in b: b["name"]=valid_name(b["name"])
    if "note" in b and (not isinstance(b["note"],str) or len(b["note"])>300): raise HTTPException(422,"Note must be at most 300 characters")
    if "duration_days" in b and b["duration_days"] is not None and (not isinstance(b["duration_days"],(int,float)) or isinstance(b["duration_days"],bool) or not float(b["duration_days"]).is_integer() or not 1<=b["duration_days"]<=3650): raise HTTPException(422,"duration_days must be a whole number from 1 to 3650, or null")
    if "quota_gb" in b and b["quota_gb"] is not None and (not isinstance(b["quota_gb"],(int,float)) or isinstance(b["quota_gb"],bool) or not 1<=b["quota_gb"]<=100000): raise HTTPException(422,"quota_gb must be 1–100000, or null")
    if "profiles" in b:
        known_profiles={p["key"] for p in PROFILES}; selected=b["profiles"]
        if not isinstance(selected,list) or not selected or any(not isinstance(k,str) or k not in known_profiles for k in selected) or len(set(selected))!=len(selected):
            raise HTTPException(422,"profiles must be a non-empty list of supported profile keys")
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        owner=owner_id_for(r)
        if owner is not None:
            assert_reseller_chain_enabled(c,owner)
        row=c.execute("SELECT * FROM clients WHERE id=?",(cid,)).fetchone()
        if not row: raise HTTPException(404,"Client not found")
        previous=dict(row)
        updates={}
        if "enabled" in b: updates["enabled"]=int(b["enabled"])
        if "name" in b: updates["name"]=b["name"]
        if "note" in b: updates["note"]=b["note"].strip()
        if "duration_days" in b:
            updates["expires_at"]=(datetime.now(timezone.utc)+timedelta(days=int(b["duration_days"]))).isoformat(timespec="seconds") if b["duration_days"] is not None else None
        if "quota_gb" in b: updates["quota_bytes"]=int(float(b["quota_gb"])*1024**3) if b["quota_gb"] is not None else None
        if "profiles" in b: updates["profile_keys"]=json.dumps(b["profiles"],separators=(",",":"))
        if not updates: raise HTTPException(422,"No fields to update")
        if owner is not None and "quota_bytes" in updates:
            new_quota=updates["quota_bytes"]
            if new_quota is None: raise HTTPException(422,"Reseller clients must have a finite quota")
            allocated=int(c.execute("SELECT COALESCE(SUM(quota_bytes),0) n FROM clients WHERE owner_id=? AND id<>?",(owner,cid)).fetchone()["n"] or 0)
            children=int(c.execute("SELECT COALESCE(SUM(quota_bytes),0) n FROM resellers WHERE parent_id=?",(owner,)).fetchone()["n"] or 0)
            parent=c.execute("SELECT quota_bytes FROM resellers WHERE id=?",(owner,)).fetchone()
            if allocated+children+new_quota>int(parent["quota_bytes"]): raise HTTPException(422,"Updated quota exceeds your remaining allocation")
        # Update keys come only from the explicit allowlisted field mapping above.
        c.execute("UPDATE clients SET "+", ".join(f"{key}=?" for key in updates)+" WHERE id=?",(*updates.values(),cid))  # nosec B608
    if ("enabled" in updates and updates["enabled"] != previous["enabled"]) or "profile_keys" in updates:
        try:
            await start_xray()
        except Exception as e:
            rollback={key:previous[key] for key in ("enabled","profile_keys") if key in updates}
            if rollback:
                # Rollback keys are restricted to enabled/profile_keys only.
                with db() as c: c.execute("UPDATE clients SET "+", ".join(f"{key}=?" for key in rollback)+" WHERE id=?",(*rollback.values(),cid))  # nosec B608
            try: await start_xray()
            except Exception as restore_error: event("ERROR",f"Xray recovery after failed client update also failed: {restore_error}")
            event("ERROR",f"Client update rolled back because Xray update failed: {e}")
            raise HTTPException(503,"Client settings were not changed because Xray could not apply the configuration")
    event("INFO",f"Updated client {cid[:8]}."); return {"ok":True}

@app.post("/api/clients/{cid}/reset-usage")
async def reset_client_usage(cid:str,r:Request):
    require_admin(r); require_csrf(r); require_client_access(r,cid)
    with db() as c:
        row=c.execute("SELECT name FROM clients WHERE id=?",(cid,)).fetchone()
        if not row: raise HTTPException(404,"Client not found")
    if Path(XRAY_BIN).exists() and xray_proc and xray_proc.poll() is None:
        try:
            pending=await asyncio.to_thread(read_xray_stats)
            await asyncio.to_thread(apply_xray_stats,pending)
        except Exception as e: raise HTTPException(503,"Could not synchronize live usage before resetting it") from e
    with db() as c: c.execute("UPDATE clients SET used_bytes=0 WHERE id=?",(cid,))
    event("INFO",f"Reset usage for client {row['name']!r} ({cid[:8]}).")
    return {"ok":True}
@app.delete("/api/clients/{cid}")
async def delete_client(cid:str,r:Request):
    require_admin(r); require_csrf(r); require_client_access(r,cid)
    with db() as c:
        row=c.execute("SELECT * FROM clients WHERE id=?",(cid,)).fetchone()
        if not row: raise HTTPException(404,"Client not found")
        previous=dict(row)
        c.execute("DELETE FROM clients WHERE id=?",(cid,))
    try:
        await start_xray()
    except Exception as e:
        with db() as c:
            c.execute("INSERT OR REPLACE INTO clients(id,name,client_uuid,sub_token,enabled,created_at,note,expires_at,quota_bytes,used_bytes,owner_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (previous["id"],previous["name"],previous["client_uuid"],previous["sub_token"],previous["enabled"],previous["created_at"],previous["note"],previous["expires_at"],previous["quota_bytes"],previous["used_bytes"],previous.get("owner_id")))
        try: await start_xray()
        except Exception as restore_error: event("ERROR",f"Xray recovery after failed client revocation also failed: {restore_error}")
        event("ERROR",f"Client revocation rolled back because Xray update failed: {e}")
        raise HTTPException(503,"Client was not revoked because Xray could not apply the configuration")
    event("INFO",f"Revoked client {cid[:8]}."); return {"ok":True}
def get_base_url(r=None):
    if BASE_URL:
        try:
            configured_host=(urlsplit(BASE_URL).hostname or "").lower()
        except ValueError:
            configured_host=""
        railway_host=PUBLIC_DOMAIN.lower()
        # Railway assigns a new *.up.railway.app hostname when a service/domain is
        # regenerated. Do not keep generating links to an old Railway hostname.
        # Explicit custom domains remain authoritative.
        if railway_host and (not configured_host or (
            configured_host.endswith(".up.railway.app") and configured_host!=railway_host
        )):
            return "https://"+PUBLIC_DOMAIN
        return BASE_URL
    if PUBLIC_DOMAIN: return "https://"+PUBLIC_DOMAIN
    if r: return f"{r.headers.get('x-forwarded-proto','https')}://{r.headers.get('x-forwarded-host') or r.headers.get('host','localhost')}"
    return "https://YOUR-RAILWAY-DOMAIN"

def active_subscription_client(token):
    if len(token)>100: raise HTTPException(404,"Not found")
    with db() as c: client=c.execute("SELECT * FROM clients WHERE sub_token=? AND enabled=1",(token,)).fetchone()
    if not client or not client_is_active(dict(client)):
        raise HTTPException(404,"Subscription not found, expired, or disabled")
    return dict(client)

def subscription_config_display_name(client, include_usage=False):
    """Build a clean client name; optionally add usage/validity to one imported config."""
    name="AbyssTunnel "+ABYSS_LOCATION_FLAG
    if not include_usage:
        return name
    used=max(0,int(client.get("used_bytes") or 0))
    quota=client.get("quota_bytes")
    used_text=f"{used/1024**3:.2f} GB"
    total_text="نامحدود" if quota is None else f"{max(0,int(quota))/1024**3:.1f} GB"
    quota_ok=quota is None or used<int(quota)
    expiry=client.get("expires_at")
    if not expiry:
        days_text="بدون انقضا"
        expiry_ok=True
    else:
        try:
            expiry_dt=datetime.fromisoformat(str(expiry).replace("Z","+00:00"))
            if expiry_dt.tzinfo is None:
                expiry_dt=expiry_dt.replace(tzinfo=timezone.utc)
            seconds_left=(expiry_dt-datetime.now(timezone.utc)).total_seconds()
            expiry_ok=seconds_left>0
            if expiry_ok:
                days_left=max(0,int((seconds_left+86399)//86400))
                days_text=f"{days_left} روز باقی‌مانده"
            else:
                days_text="منقضی‌شده"
        except (TypeError,ValueError,OverflowError):
            expiry_ok=False
            days_text="اعتبار نامشخص"
    status="✅" if quota_ok and expiry_ok else "⚠️"
    return f"{name} | {used_text} / {total_text} {status} | {days_text}"


def make_subscription_links(client, r):
    try: selected_profiles=json.loads(client.get("profile_keys") or "null")
    except (TypeError,ValueError): selected_profiles=None
    base=get_base_url(r)
    host=urlsplit(base).hostname or PUBLIC_DOMAIN or "YOUR-RAILWAY-DOMAIN"
    links=[]
    flags=get_profile_flags()
    available_profiles=[
        profile for profile in PROFILES
        if flags.get(profile["key"],False)
        and (selected_profiles is None or profile["key"] in selected_profiles)
    ]
    # Put the usage/validity suffix on one stable profile only. Prefer VLESS WebSocket;
    # if it is not part of this client's subscription, use the first available profile.
    metadata_profile_key=next(
        (profile["key"] for profile in available_profiles if profile["key"]=="ws"),
        available_profiles[0]["key"] if available_profiles else None,
    )
    for profile in available_profiles:
        network,path,mode=profile["network"],profile["path"],profile["mode"]
        proto=profile.get("protocol","vless")
        label=profile.get("subscription_label",profile["key"].replace("_","-"))
        uid=client["client_uuid"]
        display_name=subscription_config_display_name(
            client,include_usage=profile["key"]==metadata_profile_key
        )
        title=quote(display_name)
        if profile.get("security")=="reality":
            reality=get_reality_tcp_settings()
            direct_host=profile["tcp_proxy_domain"]
            direct_port=profile["tcp_proxy_port"]
            url=(f"vless://{uid}@{direct_host}:{direct_port}?encryption=none&type=tcp&security=reality"
                 f"&pbk={quote(reality['public_key'],safe='')}&fp=chrome&sni={quote(reality['server_name'],safe='')}"
                 f"&sid={reality['short_id']}&flow={quote(profile['flow'],safe='')}#{title}")
            links.append({"key":profile["key"],"label":profile["label"],"url":url})
            continue
        client_path=path
        common=f"type={network}&security=tls&sni={host}&fp=chrome&host={host}&path={quote(client_path,safe='')}"
        if mode: common+=f"&mode={quote(mode,safe='')}"
        if proto=="vless":
            url=f"vless://{uid}@{host}:443?{common}&encryption=none#{title}"
        elif proto=="trojan":
            url=f"trojan://{uid}@{host}:443?{common}#{title}"
        elif proto=="vmess":
            vmess={"v":"2","ps":display_name,"add":host,"port":"443","id":uid,"aid":"0","scy":"auto","net":"ws","type":"none","host":host,"path":client_path,"tls":"tls","sni":host,"alpn":""}
            url="vmess://"+base64.b64encode(json.dumps(vmess,separators=(",",":")).encode()).decode()
        elif proto=="shadowsocks":
            ss_password=base64.b64encode(hashlib.sha256(uid.encode()).digest()[:16]).decode()
            combined_password=get_ss2022_server_password()+":"+ss_password
            # SIP022 requires the AEAD-2022 method and a percent-encoded server:user PSK pair.
            userinfo="2022-blake3-aes-128-gcm:"+quote(combined_password,safe="")
            plugin=quote("v2ray-plugin;tls;host="+host+";path="+path,safe="")
            url=f"ss://{userinfo}@{host}:443/?plugin={plugin}#{title}"
        else:
            continue
        links.append({"key":profile["key"],"label":profile["label"],"url":url})
    return links

def subscription_text(links):
    return base64.b64encode("\n".join(item["url"] for item in links).encode()).decode()

def subscription_userinfo(client):
    """Standard subscription metadata consumed by compatible clients."""
    used=max(0,int(client.get("used_bytes") or 0))
    quota=0 if client.get("quota_bytes") is None else max(0,int(client["quota_bytes"]))
    expire=0
    value=client.get("expires_at")
    if value:
        try:
            dt=datetime.fromisoformat(str(value).replace("Z","+00:00"))
            if dt.tzinfo is None: dt=dt.replace(tzinfo=timezone.utc)
            expire=max(0,int(dt.timestamp()))
        except (TypeError,ValueError,OverflowError):
            expire=0
    return f"upload=0; download={used}; total={quota}; expire={expire}"

def render_subscription_page(client, links, sub_url, qr_url, usage_history=None):
    usage_history=usage_history or []
    quota=client["quota_bytes"]
    used_bytes=max(0,int(client["used_bytes"] or 0))
    usage=used_bytes/1024**3
    quota_text="نامحدود" if quota is None else f"{quota/1024**3:.2f} GB"
    usage_pct=0 if quota is None or int(quota)<=0 else min(100,round(used_bytes/int(quota)*100))
    remaining_text="نامحدود" if quota is None else f"{max(0,int(quota)-used_bytes)/1024**3:.2f} GB"
    expiry_raw=client.get("expires_at")
    expiry=str(expiry_raw)[:10] if expiry_raw else "بدون انقضا"
    created_display=str(client.get("created_at") or "")[:10] or "—"
    profile_labels=[item["label"] for item in links]
    profile_summary="، ".join(profile_labels[:3]) + (f" و {len(profile_labels)-3} مورد دیگر" if len(profile_labels)>3 else "")
    cards="".join(
        '<div class="profile-choice" data-profile-choice="'+html_escape(item["key"],quote=True)+'">'
        '<a class="profile" href="'+html_escape(item["url"],quote=True)+'"><span class="profile-icon" aria-hidden="true">↗</span>'
        '<span class="profile-main"><b>'+html_escape(item["label"])+'</b><small>TLS · '+html_escape(item["label"])+'</small></span>'
        '<span class="profile-open">باز کردن</span></a>'
        '<div class="profile-latency" data-latency="'+html_escape(item["key"],quote=True)+'">پینگ تقریبی مسیر: <span>—</span></div></div>'
        for item in links
    )
    template="""<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400..800&display=swap" rel="stylesheet"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="color-scheme" content="dark"><meta name="theme-color" content="#080b12"><title>Abyss Tunnel · اشتراک خصوصی</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(ellipse at 50% -15%,rgba(190,192,200,.065) 0,transparent 48%),#050506;color:#e6e6ea;font:15px system-ui,-apple-system,sans-serif}.shell{width:min(820px,100%);margin:auto;padding:28px 16px 44px}.top,.row,.profile{display:flex;align-items:center;justify-content:space-between;gap:14px}.brand{font-size:12px;letter-spacing:.18em;color:#8de8d6;font-weight:800}.badge{font-size:11px;color:#8de8d6;border:1px solid #275c58;padding:7px 10px;border-radius:99px}.hero{margin:25px 0 16px;padding:25px;border:1px solid #25434b;border-radius:24px;background:linear-gradient(135deg,rgba(18,39,49,.96),rgba(13,20,32,.97));box-shadow:0 22px 70px #0005}.eyebrow{font-size:11px;color:#8de8d6;letter-spacing:.12em}.hero h1{font-size:clamp(25px,6vw,38px);line-height:1.2;margin:12px 0 8px;overflow-wrap:anywhere}.muted,small{color:#91a3b4;line-height:1.8}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:14px 0}.metric,.panel{background:#101722;border:1px solid #222f3f;border-radius:16px;padding:16px;min-width:0}.metric small{display:block;font-size:11px}.metric b{display:block;font-size:16px;margin-top:7px;overflow-wrap:anywhere}.section-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0 0 12px}.section-head h2{font-size:16px;margin:0}.profiles{display:grid;gap:9px}.profile{padding:13px;text-decoration:none;color:#edf5f7;border:1px solid #263447;border-radius:13px;background:#0b111b;min-width:0}.profile:hover{border-color:#76e4d1;background:#101e27}.profile-icon{width:34px;height:34px;display:grid;place-items:center;border-radius:10px;background:#173b3c;color:#8de8d6;flex-shrink:0}.profile>span:nth-child(2){flex:1;min-width:0}.profile b,.profile small{display:block;overflow-wrap:anywhere}.profile-open{font-size:12px;color:#8de8d6;white-space:nowrap}.profile-choice{min-width:0;overflow:hidden;border:1px solid #263447;border-radius:13px;background:linear-gradient(145deg,#101217,#0a0b0e);transition:border-color .18s,background .18s}.profile-choice:hover{border-color:#59616c}.profile-choice .profile{border:0;border-radius:0;background:transparent}.profile-choice .profile:hover{background:rgba(255,255,255,.025)}.profile-latency{display:flex;align-items:center;gap:5px;padding:0 13px 10px;font-size:11px;color:#91a3b4}.profile-latency span{color:#d8d9dd;font-weight:800;font-variant-numeric:tabular-nums}.carrier-tools{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.6fr);gap:12px;align-items:center;margin-bottom:13px;padding:13px;border:1px solid #263748;border-radius:12px;background:#0b111b}.share{display:grid;grid-template-columns:minmax(0,1fr) 160px;gap:16px;align-items:center}.linkbox{direction:ltr;text-align:left;width:100%;background:#080d15;color:#c6d6df;border:1px solid #2a3b4d;border-radius:10px;padding:12px;font:12px ui-monospace,monospace;overflow-wrap:anywhere}.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;margin-top:9px;padding:11px 14px;border-radius:10px;border:1px solid #2b4651;background:#152630;color:#eaf8f6;font:inherit;cursor:pointer;text-decoration:none}.btn.primary{background:#8de8d6;color:#061412;border-color:#8de8d6;font-weight:800}.qr{display:block;width:160px;max-width:100%;padding:9px;border-radius:13px;background:#fff;aspect-ratio:1}.footer{text-align:center;font-size:11px;color:#65778a;margin-top:24px;line-height:1.9}.warning{color:#d8c58a;font-size:12px;margin-top:12px;line-height:1.8}.usage-panel{margin:0 0 14px}.usage-track{height:7px;margin:12px 0;border-radius:99px;background:var(--ab-line);overflow:hidden}.usage-track span{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,var(--ab-accent),var(--ab-accent-hi));transition:width .2s ease}.usage-visual{display:grid;grid-template-columns:150px minmax(0,1fr);gap:20px;align-items:center}.usage-gauge{width:142px;max-width:100%;aspect-ratio:1;border-radius:50%;display:grid;place-items:center;background:conic-gradient(var(--ab-accent) calc(var(--usage)*1%),var(--ab-line) 0);box-shadow:0 8px 22px rgba(0,0,0,.09),inset 0 1px rgba(255,255,255,.06);position:relative}.usage-gauge:before{content:"";position:absolute;inset:10px;border-radius:50%;background:var(--ab-panel);border:1px solid var(--ab-line)}.usage-gauge>span{position:relative;z-index:1;font-size:21px;font-weight:800;text-align:center}.usage-gauge small{display:block;font-size:10px;font-weight:500}.usage-detail{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.usage-detail>div{padding:14px;border:1px solid var(--ab-line);border-radius:13px;background:var(--ab-glass)}.usage-detail small,.usage-detail b{display:block}.usage-detail b{margin-top:7px;font-size:17px;overflow-wrap:anywhere}.usage-chart-ranges{display:flex;gap:5px;flex-shrink:0}

/* Desktop reference correction: align the subscriber usage chart heading and period controls. */
@media(min-width:851px){
 html body .usage-chart-panel .section-head{direction:ltr!important}
 html body .usage-chart-panel .section-head>h2{direction:rtl!important;text-align:right!important}
 html body .usage-chart-panel .usage-chart-ranges{direction:ltr!important}
}
.usage-chart-ranges button{min-width:39px;min-height:30px;padding:5px 8px;border-radius:9px;border:1px solid var(--ab-line);background:rgba(230,230,235,.025);color:var(--ab-muted);font:600 11px Vazirmatn,Tahoma,sans-serif;cursor:pointer}.usage-chart-ranges button[aria-pressed="true"]{border-color:rgba(210,212,218,.42);background:linear-gradient(145deg,rgba(200,202,208,.20),rgba(110,112,118,.10));color:var(--ab-text);box-shadow:inset 0 1px rgba(255,255,255,.08)}.usage-chart-wrap{width:100%;min-width:0;overflow:hidden}.usage-chart-wrap canvas{display:block;width:100%;height:155px;max-width:100%;border-radius:10px}.usage-chart-note{min-height:22px;margin-top:5px;font-size:11px;color:var(--ab-muted);line-height:1.7}.usage-chart-legend{display:flex;align-items:center;gap:7px;font-size:10px;color:var(--ab-muted);margin-top:5px}.usage-chart-legend span{display:inline-block;width:17px;height:2px;background:#d0d1d5;box-shadow:0 0 8px rgba(210,212,218,.2)}.service-details-panel{display:none}.service-details-mobile-metrics{display:none}.service-details-identity{display:grid;gap:6px;padding:11px;border-radius:12px;background:rgba(230,230,235,.025);border:1px solid var(--ab-line);margin-bottom:9px}.service-details-identity small{font-size:11px}.service-details-identity strong{font-size:17px;overflow-wrap:anywhere}.service-details-list{display:grid;gap:2px;margin:0}.service-details-list>div{display:grid;grid-template-columns:minmax(0,.9fr) minmax(0,1.1fr);align-items:start;gap:6px;padding:8px 0;border-bottom:1px solid rgba(178,181,187,.10)}.service-details-list dt{color:var(--ab-muted);font-size:10px;line-height:1.7}.service-details-list dd{margin:0;color:var(--ab-text);font-size:10px;font-weight:700;line-height:1.7;overflow-wrap:anywhere}.service-copy{display:flex;width:100%;min-height:38px;margin-top:11px;padding:8px;font-size:12px}@media(max-width:1100px){.service-details-panel{display:none!important}}@media(max-width:560px){.usage-chart-panel{min-width:0}.usage-chart-panel .section-head{align-items:flex-start}.usage-chart-ranges button{min-width:35px;padding:5px 6px}.usage-chart-wrap canvas{height:150px}}@media(max-width:500px){.usage-visual{grid-template-columns:105px minmax(0,1fr);gap:12px}.usage-gauge{width:104px}.usage-gauge:before{inset:7px}.usage-gauge>span{font-size:17px}.usage-detail{grid-template-columns:1fr}.usage-detail>div{padding:10px}}@media(max-width:560px){.shell{padding:18px 11px 30px}.hero{padding:19px;border-radius:19px}.grid{grid-template-columns:1fr 1fr}.share{grid-template-columns:1fr}.qr{width:145px;margin:8px auto 0}.profile{gap:9px;padding:11px}.profile-open{font-size:11px}.metric,.panel{padding:13px}}@media(max-width:360px){.grid{grid-template-columns:1fr}.profile-open{display:none}}
</style><style id="abyss-premium-upgrade">
:root{color-scheme:dark;--abyss-bg:#070a10;--abyss-panel:#101722;--abyss-line:#263748;--abyss-mint:#8de8d6;--abyss-text:#edf3fb;--abyss-muted:#9aabbd}
html{scroll-behavior:smooth}body{background-color:var(--abyss-bg)}body:before{content:"";position:fixed;inset:0;pointer-events:none;z-index:-1;background:radial-gradient(ellipse at 80% -10%,rgba(43,130,125,.16),transparent 42%),radial-gradient(ellipse at 0% 40%,rgba(37,66,107,.13),transparent 42%)}
.card,.panel,.box,.section,.stat,.metric,.client-card{border-color:var(--abyss-line)!important;box-shadow:0 12px 36px rgba(0,0,0,.14);transition:border-color .18s ease,transform .18s ease,box-shadow .18s ease}
button,.btn,a.button{transition:filter .15s ease,transform .15s ease,box-shadow .15s ease}button:hover,.btn:hover,a.button:hover{filter:brightness(1.08);transform:translateY(-1px)}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--abyss-mint);outline-offset:3px}
input,select,textarea{max-width:100%;min-width:0}table{display:block;max-width:100%;overflow-x:auto;border-collapse:collapse}main,.container,.wrap{min-width:0}
@media(max-width:600px){body{font-size:14px}main,.container,.wrap{padding-left:12px!important;padding-right:12px!important}.card,.panel,.box{border-radius:15px!important}.row{flex-wrap:wrap}.row>*{max-width:100%}button,.btn{min-height:42px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
</style><style id="abyss-subscription-reference">
:root{color-scheme:dark;--ab-bg:#020202;--ab-panel:rgba(13,13,14,.96);--ab-line:rgba(178,181,187,.18);--ab-accent:#b9bbc1;--ab-accent-hi:#f0f0f2;--ab-text:#eeeef0;--ab-muted:#a2a2a7;--ab-glass:rgba(230,230,235,.035);--abyss-mint:#a9b9ac}
html,body{background-color:#020202!important;color:#eeeef0!important}
body{background-image:radial-gradient(1px 1px at 8% 14%,rgba(220,222,226,.45) 0,transparent 1.4px),radial-gradient(1px 1px at 72% 36%,rgba(220,222,226,.32) 0,transparent 1.4px),radial-gradient(1px 1px at 35% 81%,rgba(220,222,226,.38) 0,transparent 1.4px),radial-gradient(ellipse at 82% 14%,rgba(185,187,193,.055),transparent 38%),linear-gradient(145deg,#020202,#070707 58%,#030303)!important}
body:before{z-index:0!important;opacity:.28!important;background:linear-gradient(118deg,transparent 0 16%,rgba(200,202,208,.045) 16.08%,transparent 16.24% 43%,rgba(185,188,194,.025) 43.08%,transparent 43.24% 72%,rgba(220,221,225,.035) 72.08%,transparent 72.22%)!important}
.shell{position:relative;z-index:1}
.brand{color:#d3d5da!important;letter-spacing:.18em}
.abyss-brand-row{display:flex;align-items:center;gap:9px;letter-spacing:.14em;direction:ltr}
.abyss-logo-mark{display:inline-block;width:27px;height:27px;flex:0 0 27px;border-radius:50%;position:relative;background:radial-gradient(circle at center,#050505 0 27%,transparent 29%);isolation:isolate}
.abyss-logo-mark:before{content:"";position:absolute;inset:-2px;border-radius:50%;background:repeating-conic-gradient(from 0deg,rgba(210,213,218,.6) 0deg .55deg,transparent .7deg 3.2deg);mask:radial-gradient(circle,transparent 0 27%,#000 30% 63%,transparent 76%);opacity:.62}
.brand-name{display:grid;gap:2px;color:#e4e5e8;font-size:12px;font-weight:800;letter-spacing:.16em}
.brand-name small{display:block;font-size:9px;letter-spacing:.22em;opacity:.75;text-align:center}
.badge,.eyebrow,.profile-open{color:#c1c4ca!important}
.badge{border-color:rgba(178,181,187,.22)!important;background:rgba(230,230,235,.035)!important}
.hero{border-color:rgba(178,181,187,.20)!important;background:linear-gradient(150deg,rgba(19,19,21,.98),rgba(5,5,6,.98))!important;box-shadow:0 22px 70px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.035)!important}
.metric,.panel{background:linear-gradient(145deg,rgba(17,17,19,.97),rgba(8,8,9,.97))!important;border-color:rgba(178,181,187,.18)!important;box-shadow:0 14px 36px rgba(0,0,0,.20),inset 0 1px 0 rgba(255,255,255,.025)!important}
.profile,.carrier-tools{background:rgba(10,10,11,.94)!important;border-color:rgba(178,181,187,.18)!important;color:#eeeef0!important}
.profile:hover{border-color:rgba(195,198,205,.42)!important;background:rgba(22,22,24,.98)!important}
.profile-icon{background:rgba(195,198,205,.09)!important;color:#d2d4d8!important}




.btn{border-color:rgba(178,181,187,.25)!important;background:rgba(230,230,235,.045)!important;color:#ececef!important}
.btn.primary{background:linear-gradient(145deg,#c8c9cc,#96989e)!important;color:#09090a!important;border-color:rgba(225,226,230,.42)!important;font-weight:800}
.usage-track{background:rgba(178,181,187,.12)!important}
.usage-track span{background:linear-gradient(90deg,#9eafa2,#d2d4d8)!important}
.usage-gauge{background:conic-gradient(var(--ab-accent) calc(var(--usage)*1%),var(--ab-line) 0)!important}
.usage-gauge:before{background:#0c0c0d!important;border-color:rgba(178,181,187,.18)!important}
.footer{color:#888a90!important}
.abyss-utility-links a{border-color:rgba(178,181,187,.18)!important;background:rgba(230,230,235,.035)!important;color:#aeb0b6!important}
.warning{color:#bdbfc5!important}
@media(max-width:700px){body:before{display:none!important}.shell{padding-top:18px!important}.brand-name{font-size:11px!important}}
body[data-sub-url] #abyssThemeDock.floating{left:14px!important;right:auto!important;top:14px!important}
@media(max-width:700px){
 body[data-sub-url] #abyssThemeDock.floating{left:10px!important;right:auto!important;top:10px!important;max-width:calc(100vw - 20px)!important}
 body[data-sub-url] .shell{padding-top:62px!important}
 body[data-sub-url] .shell>.top{display:flex!important;align-items:center!important;justify-content:space-between!important;gap:8px!important;flex-wrap:wrap!important;min-width:0!important}
 body[data-sub-url] .shell>.top>.abyss-brand-row{min-width:0!important;flex:1 1 130px!important}
 body[data-sub-url] .shell>.top>.badge{flex:0 1 auto!important;white-space:nowrap!important}
}
@media(min-width:1101px){
 .shell{width:min(1480px,100%);padding:22px clamp(24px,3vw,48px) 36px;display:grid;grid-template-columns:repeat(24,minmax(0,1fr));grid-auto-rows:min-content;grid-auto-flow:row;gap:14px;align-items:start;align-content:start}
 .shell>.top{grid-column:1/-1!important;grid-row:1!important;margin:0;min-width:0}
 .shell>.hero,.shell>.grid{display:none!important}
 .shell>.service-details-panel{display:block!important;grid-column:20/-1!important;grid-row:2!important;margin:0;min-width:0;align-self:stretch}
 .shell>.usage-panel{grid-column:15/20!important;grid-row:2!important;margin:0;align-self:stretch}
 .shell>.usage-chart-panel{grid-column:7/15!important;grid-row:2!important;margin:0;align-self:stretch}
 .shell>.share-panel{grid-column:1/7!important;grid-row:2!important;margin:0!important;align-self:stretch}
 .shell>.profiles-panel{grid-column:1/-1!important;grid-row:3!important;margin:0;align-self:start}
 .shell>.profiles-panel .profiles{grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
 .shell>.footer{grid-column:1/-1!important;grid-row:4!important;margin-top:0}
 .shell>#abyssTroubleshoot{grid-column:7/-1!important;grid-row:5!important;width:100%;min-width:0;margin:0!important}
 .shell>#abyssTroubleshoot+.panel{grid-column:1/7!important;grid-row:5!important;width:100%;min-width:0;margin:0!important}
 .shell>#abyssTroubleshoot+.panel+.panel{grid-column:1/-1!important;grid-row:6!important;width:100%;min-width:0;margin:0!important}
 .usage-visual{grid-template-columns:112px minmax(0,1fr);gap:12px}
 .usage-gauge{width:110px}
 .usage-gauge:before{inset:8px}
 .usage-gauge>span{font-size:18px}
 .usage-detail{grid-template-columns:1fr;gap:8px}
 .usage-detail>div{padding:10px}
 .usage-detail b{font-size:14px}
 .carrier-tools{grid-template-columns:minmax(0,1fr);gap:8px}
 .share{grid-template-columns:minmax(0,1fr) 112px;gap:10px}
 .qr{width:112px}
 .profile{gap:9px;padding:11px}
 .profile-open{font-size:11px}
}
@media(min-width:851px) and (max-width:1100px){.shell{width:min(920px,100%);padding:24px 20px 38px}}
@media(max-width:700px){
 .shell{display:flex!important;flex-direction:column!important;align-items:stretch!important;gap:12px!important}
 .shell>.service-details-panel{display:block!important;order:1;margin:0!important}
 .shell>.hero,.shell>.grid{display:none!important}
 .shell>.share-panel{order:2;margin:0!important}
 .shell>.profiles-panel{order:3;margin:0!important}
 .shell>.usage-panel{order:4;margin:0!important}
 .shell>.usage-chart-panel{order:5;margin:0!important}
 .shell>.footer{order:6;margin:0!important}
 .shell>#abyssTroubleshoot{order:7}
 .shell>#abyssTroubleshoot+.panel{order:8}
 .shell>#abyssTroubleshoot+.panel+.panel{order:9}
 .service-details-mobile-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin-top:10px}
 .service-details-mobile-metrics>div{min-width:0;padding:9px 7px;border:1px solid var(--ab-line);border-radius:10px;background:var(--ab-glass)}
 .service-details-mobile-metrics small,.service-details-mobile-metrics strong{display:block;overflow-wrap:anywhere}
 .service-details-mobile-metrics small{font-size:10px}
 .service-details-mobile-metrics strong{margin-top:5px;font-size:12px}
}
</style><style id="abyss-subscription-download-layout">
/* Keep diagnostics and official app downloads full-width; the app list is a balanced grid. */
.shell>#abyssTroubleshoot{grid-column:1/-1!important;grid-row:auto!important;width:100%!important;min-width:0!important;margin:0!important}
.shell>#abyssTroubleshoot+.panel{grid-column:1/-1!important;grid-row:auto!important;width:100%!important;min-width:0!important;margin:0!important}
.shell>#abyssTroubleshoot+.panel+.panel{grid-column:1/-1!important;grid-row:auto!important;width:100%!important;min-width:0!important;margin:0!important}
.shell>#abyssTroubleshoot+.panel .profiles{display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:10px!important}
@media(min-width:901px) and (max-width:1100px){.shell>#abyssTroubleshoot+.panel .profiles{grid-template-columns:repeat(3,minmax(0,1fr))!important}}
@media(min-width:701px) and (max-width:900px){.shell>#abyssTroubleshoot+.panel .profiles{grid-template-columns:repeat(2,minmax(0,1fr))!important}}
@media(max-width:700px){.shell>#abyssTroubleshoot+.panel .profiles{grid-template-columns:minmax(0,1fr)!important}}
</style><style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head><body data-sub-url="__SUB_URL__"><main class="shell"><header class="top"><div class="abyss-brand-row"><span class="brand-name">ABYSS TUNNEL<small>• I T A •</small></span></div><span class="badge">PRIVATE SUBSCRIPTION</span></header><section class="panel service-details-panel"><div class="section-head"><h2>مشخصات سرویس</h2><span class="badge">فعال</span></div><div class="service-details-identity"><small>نام سرویس</small><strong>__CLIENT_NAME__</strong></div><dl class="service-details-list"><div><dt>پروفایل‌ها</dt><dd>__PROFILE_SUMMARY__</dd></div><div><dt>تاریخ ایجاد</dt><dd>__CREATED__</dd></div><div><dt>اعتبار تا</dt><dd>__EXPIRY__</dd></div></dl><div class="service-details-mobile-metrics" aria-label="خلاصه مصرف سرویس"><div><small>حجم کل</small><strong>__QUOTA__</strong></div><div><small>مصرف‌شده</small><strong>__USED__ GB</strong></div><div><small>باقی‌مانده</small><strong>__REMAINING__</strong></div></div><button class="btn primary service-copy" onclick="copySub()">کپی لینک اشتراک</button></section><section class="hero"><div class="eyebrow">YOUR CONNECTION · YOUR CONTROL</div><h1>اشتراک خصوصی شما</h1><p class="muted">پروفایل موردنظرت را انتخاب کن یا لینک اشتراک را در کلاینت سازگار وارد کن.</p><div class="row"><div><small>نام سرویس</small><div style="font-size:19px;font-weight:800;overflow-wrap:anywhere">__CLIENT_NAME__</div></div><button class="btn primary" onclick="copySub()">کپی لینک اشتراک</button></div></section><section class="grid"><div class="metric"><small>مصرف‌شده</small><b>__USED__ GB</b></div><div class="metric"><small>حجم کل</small><b>__QUOTA__</b></div><div class="metric"><small>باقی‌مانده</small><b>__REMAINING__</b></div><div class="metric"><small>اعتبار تا</small><b>__EXPIRY__</b></div></section><section class="panel usage-panel"><div class="row"><b>مصرف ترافیک <span class="help-dot" title="نمودار درصد حجم مصرف‌شده از سقف مجاز سرویس را نشان می‌دهد.">؟</span></b><span>__USAGE_PERCENT__٪</span></div><div class="usage-visual"><div class="usage-gauge" style="--usage:__USAGE_PERCENT__" role="img" aria-label="مصرف __USAGE_PERCENT__ درصد"><span>__USAGE_PERCENT__٪<small>مصرف‌شده</small></span></div><div class="usage-detail"><div><small>حجم مصرف‌شده</small><b>__USED__ GB</b></div><div><small>حجم باقی‌مانده</small><b>__REMAINING__</b></div></div></div><div class="usage-track" role="progressbar" aria-label="مصرف ترافیک" aria-valuemin="0" aria-valuemax="100" aria-valuenow="__USAGE_PERCENT__"><span style="width:__USAGE_PERCENT__%"></span></div><small class="muted">حجم مصرفی از آمار ثبت‌شدهٔ Xray محاسبه می‌شود؛ ممکن است با تأخیر کوتاهی به‌روز شود.</small></section><section class="panel usage-chart-panel"><div class="section-head"><h2 id="clientUsageChartTitle">نمودار مصرف</h2><div class="usage-chart-ranges" role="group" aria-label="بازهٔ نمودار مصرف"><button type="button" data-usage-days="7" aria-pressed="false">7d</button><button type="button" data-usage-days="30" aria-pressed="true">30d</button><button type="button" data-usage-days="90" aria-pressed="false">90d</button></div></div><div class="usage-chart-wrap"><canvas id="clientUsageChart" role="img" aria-label="نمودار تاریخی مصرف سرویس"></canvas></div><div id="clientUsageChartNote" class="usage-chart-note" aria-live="polite">در حال آماده‌سازی نمودار…</div><div class="usage-chart-legend"><span></span> مصرف ثبت‌شدهٔ سرویس (GB)</div></section><section class="panel profiles-panel"><div class="section-head"><h2>پروفایل‌های اتصال</h2><span class="badge">__COUNT__ PROFILES</span></div><div class="carrier-tools"><div><button type="button" class="btn primary" id="measureProfileLatency" aria-busy="false">تست پینگ کانفیگ‌ها</button></div><div><small>زمان تقریبی پاسخ مسیر هر کانفیگ از سمت سرور نمایش داده می‌شود؛ این عدد پینگ گوشی یا سرعت دانلود و آپلود نیست.</small><div id="profileLatencyStatus" role="status" aria-live="polite"></div></div></div><div class="profiles" id="profileChoices">__PROFILES__</div><p class="warning">اگر کلاینت شما از لینک اشتراک پشتیبانی می‌کند، لینک اصلی را وارد کنید تا همه پروفایل‌ها یکجا اضافه شوند.</p></section><section class="panel share-panel" style="margin-top:14px"><div class="section-head"><h2>لینک واحد اشتراک</h2><span class="badge">ONE LINK</span></div><p class="muted">همین یک لینک را هم در مرورگر باز کن و هم در برنامهٔ سازگار وارد کن؛ مرورگر صفحه مدیریت اشتراک را می‌بیند و برنامه، فهرست پروفایل‌ها و اطلاعات حجم را دریافت می‌کند.</p><div class="share"><div><input class="linkbox" readonly value="__SUB_URL__" aria-label="Subscription URL"><button class="btn primary" onclick="copySub()">کپی لینک واحد</button></div><img class="qr" src="__QR_URL__" alt="QR code for subscription link" width="160" height="160"></div></section><footer class="footer">ABYSS TUNNEL · PRIVATE BY DESIGN<br>این صفحه را فقط با صاحب سرویس به اشتراک بگذار؛ لینک اشتراک مانند رمز دسترسی عمل می‌کند.<div class="abyss-utility-links" style="justify-content:center"><a href="https://github.com/bodisbos-cmd/Void" target="_blank" rel="noopener">⌘ GitHub</a><a href="https://github.com/bodisbos-cmd/Void/stargazers" target="_blank" rel="noopener">☆ ستاره دادن</a><a href="#support-link-not-configured" onclick="if(this.getAttribute('href')==='#support-link-not-configured'){alert('لینک حمایت مالی هنوز در تنظیمات سرویس ثبت نشده است.');return false}">◇ حمایت از پروژه</a><a href="https://t.me/AbyssTunnel" target="_blank" rel="noopener noreferrer">✈ تلگرام</a></div></footer></main><script>async function copySub(){const u=document.body.dataset.subUrl;try{await navigator.clipboard.writeText(u);alert('لینک اشتراک کپی شد')}catch(e){const x=document.querySelector('.linkbox');x.focus();x.select();alert('لینک را به‌صورت دستی کپی کن')}}</script><script id="client-usage-chart">
const clientUsageHistory=__USAGE_HISTORY__;
(()=>{
 const canvas=document.getElementById('clientUsageChart'),note=document.getElementById('clientUsageChartNote');
 if(!canvas||!note)return;
 const ctx=canvas.getContext('2d');
 if(!ctx){note.textContent='نمایش نمودار در این مرورگر پشتیبانی نمی‌شود.';return}
 const buttons=[...document.querySelectorAll('[data-usage-days]')];
 let days=30;
 const number=new Intl.NumberFormat('fa-IR',{maximumFractionDigits:1});
 const gb=value=>Math.max(0,Number(value)||0)/1073741824;
 function draw(){
  const ratio=Math.min(2,window.devicePixelRatio||1);
  const width=Math.max(220,Math.floor(canvas.getBoundingClientRect().width||300));
  const height=155;
  canvas.width=Math.round(width*ratio);canvas.height=Math.round(height*ratio);
  ctx.setTransform(ratio,0,0,ratio,0,0);ctx.clearRect(0,0,width,height);
  const now=Math.floor(Date.now()/1000),cutoff=now-days*86400;
  let points=(Array.isArray(clientUsageHistory)?clientUsageHistory:[])
   .filter(p=>Number.isFinite(Number(p.at))&&Number(p.at)>=cutoff&&Number(p.at)<=now+60)
   .map(p=>({at:Number(p.at),value:gb(p.used_bytes)})).sort((a,b)=>a.at-b.at);
  if(points.length>144){const step=Math.ceil(points.length/144);const all=points;points=all.filter((p,i)=>i%step===0);if(points[points.length-1].at!==all[all.length-1].at)points.push(all[all.length-1])}
  const pad={left:38,right:9,top:9,bottom:25},plotW=Math.max(30,width-pad.left-pad.right),plotH=height-pad.top-pad.bottom;
  const maxValue=Math.max(1,...points.map(p=>p.value))*1.08;
  ctx.font='10px Vazirmatn,Tahoma,sans-serif';ctx.lineWidth=1;
  for(let i=0;i<=4;i++){
   const y=pad.top+plotH*i/4;
   ctx.strokeStyle='rgba(190,192,198,.12)';ctx.beginPath();ctx.moveTo(pad.left,y);ctx.lineTo(width-pad.right,y);ctx.stroke();
   ctx.fillStyle='rgba(190,192,198,.76)';ctx.textAlign='left';ctx.textBaseline='middle';
   ctx.fillText(number.format(maxValue*(1-i/4)),2,y);
  }
  if(points.length){
   const span=Math.max(1,points[points.length-1].at-points[0].at);
   const x=p=>pad.left+(p.at-points[0].at)/span*plotW;
   const y=p=>pad.top+plotH-(p.value/maxValue)*plotH;
   ctx.fillStyle='rgba(205,207,213,.07)';ctx.beginPath();ctx.moveTo(x(points[0]),pad.top+plotH);
   points.forEach(p=>ctx.lineTo(x(p),y(p)));ctx.lineTo(x(points[points.length-1]),pad.top+plotH);ctx.closePath();ctx.fill();
   ctx.strokeStyle='rgba(220,222,228,.94)';ctx.lineWidth=2;ctx.lineJoin='round';ctx.lineCap='round';ctx.beginPath();
   points.forEach((p,i)=>{if(i===0)ctx.moveTo(x(p),y(p));else ctx.lineTo(x(p),y(p))});ctx.stroke();
   const last=points[points.length-1];ctx.fillStyle='#e3e4e7';ctx.beginPath();ctx.arc(x(last),y(last),3,0,Math.PI*2);ctx.fill();
   [points[0],points[Math.floor((points.length-1)/2)],last].forEach((p,i)=>{
    const label=new Date(p.at*1000).toLocaleDateString('fa-IR',{month:'numeric',day:'numeric'});
    ctx.fillStyle='rgba(190,192,198,.76)';ctx.textBaseline='top';ctx.textAlign=i===0?'left':i===2?'right':'center';
    ctx.fillText(label,x(p),height-18);
   });
  }
  canvas.dataset.renderedPoints=String(points.length);canvas.dataset.periodDays=String(days);
  note.textContent=points.length<2?'تاریخچه پس از ثبت نمونه‌های ساعتی تکمیل می‌شود.':'نمایش '+number.format(points.length)+' نمونهٔ ثبت‌شده در '+number.format(days)+' روز گذشته.';
 }
 buttons.forEach(button=>button.addEventListener('click',()=>{days=Number(button.dataset.usageDays);buttons.forEach(item=>item.setAttribute('aria-pressed',String(item===button)));draw()}));
 window.addEventListener('resize',draw,{passive:true});
 if(document.fonts&&document.fonts.ready)document.fonts.ready.then(draw).catch(()=>{});
 draw();
})();
</script><script id="abyss-profile-results">(()=>{const list=document.getElementById('profileChoices'),button=document.getElementById('measureProfileLatency'),status=document.getElementById('profileLatencyStatus');if(!button||!list)return;button.addEventListener('click',async()=>{button.disabled=true;button.setAttribute('aria-busy','true');button.textContent='در حال تست کانفیگ‌ها…';if(status)status.textContent='برای هر پروفایل، زمان پاسخ مسیر از سرور اندازه‌گیری می‌شود.';try{const token=location.pathname.split('/').filter(Boolean).pop();const response=await fetch('/s/'+encodeURIComponent(token)+'/diagnostics',{cache:'no-store'});const data=await response.json();if(!response.ok)throw new Error(data.detail||'تست پینگ ناموفق بود');const checks=Array.isArray(data.route_checks)?data.route_checks:[];const byKey=new Map(checks.map(x=>[x.key,x]));const cards=[...list.querySelectorAll('[data-profile-choice]')];let passed=0;cards.forEach(card=>{const result=byKey.get(card.dataset.profileChoice),label=card.querySelector('[data-latency] span');const rawMs=result?.route_latency_ms??result?.latency_ms;const ms=result&&result.route_ok&&Number.isFinite(Number(rawMs))?Math.round(Number(rawMs)):null;if(ms!==null)passed++;if(label)label.textContent=ms===null?'بدون پاسخ':ms+' ms';card.dataset.measuredLatency=ms===null?'':String(ms);card.dataset.measuredOk=String(ms!==null);card.dataset.measurementType='server-route-response';const line=card.querySelector('.profile-latency');if(line)line.title='زمان پاسخ مسیر از سمت سرور؛ نه پینگ گوشی یا تست سرعت'});cards.sort((a,b)=>{const av=a.dataset.measuredLatency,bv=b.dataset.measuredLatency;if(a.dataset.measuredOk!==b.dataset.measuredOk)return a.dataset.measuredOk==='true'?-1:1;if(av===''&&bv!=='')return 1;if(av!==''&&bv==='')return -1;return Number(av||Infinity)-Number(bv||Infinity)});cards.forEach(card=>list.appendChild(card));if(status)status.textContent=passed+' از '+cards.length+' کانفیگ پاسخ دادند. عددها زمان پاسخ مسیر از سرورند؛ پینگ گوشی و سرعت دانلود/آپلود نیستند.'}catch(error){if(status)status.textContent='تست پینگ انجام نشد: '+error.message}finally{button.disabled=false;button.setAttribute('aria-busy','false');button.textContent='تست دوبارهٔ پینگ کانفیگ‌ها'}})})();</script></body></html>"""
    return inject_support_links((template.replace("__SUB_URL__",html_escape(sub_url,quote=True))
        .replace("__CLIENT_NAME__",html_escape(client["name"]))
        .replace("__PROFILE_SUMMARY__",html_escape(profile_summary))
        .replace("__CREATED__",html_escape(created_display))
        .replace("__USED__",f"{usage:.3f}")
        .replace("__QUOTA__",html_escape(quota_text))
        .replace("__REMAINING__",html_escape(remaining_text))
        .replace("__USAGE_PERCENT__",str(usage_pct))
        .replace("__EXPIRY__",html_escape(expiry))
        .replace("__PROFILES__",cards)
        .replace("__COUNT__",str(len(links)))
        .replace("__QR_URL__",html_escape(qr_url,quote=True))
        .replace("__USAGE_HISTORY__",json.dumps(usage_history,separators=(",",":")))
        .replace("__SUB_JSON__",json.dumps(sub_url))).replace("<style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head>",ABYSS_THEME_CSS+ABYSS_THEME_POLISH_CSS+"<style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head>").replace("</body>",ABYSS_THEME_JS+ABYSS_TOUCH_RESPONSIVE_CSS+ABYSS_TOUCH_RESPONSIVE_JS+"</body>"))

@app.get("/api/clients/{cid}/subscription")
async def subscription_link(cid:str,r:Request):
    require_admin(r); require_client_access(r,cid)
    with db() as c: row=c.execute("SELECT sub_token FROM clients WHERE id=?",(cid,)).fetchone()
    if not row: raise HTTPException(404,"Client not found")
    base=get_base_url(r); token=row["sub_token"]
    single_url=f"{base}/sub/{token}"
    return JSONResponse({"url":single_url,"page_url":single_url,"subscription_url":single_url,"qr_url":f"{single_url}/qr"},headers={"Cache-Control":"no-store","X-Robots-Tag":"noindex, nofollow"})

@app.get("/sub/{token}")
async def subscription(token:str,r:Request):
    """One shareable URL: browsers get the branded page; subscription clients get Base64."""
    client=active_subscription_client(token)
    links=make_subscription_links(client,r)
    accept=r.headers.get("accept","").lower()
    agent=r.headers.get("user-agent","").lower()
    browser_request=("text/html" in accept and any(x in agent for x in ("mozilla","chrome","safari","firefox","edg/","opr/")))
    headers={"Cache-Control":"no-store","X-Robots-Tag":"noindex, nofollow","Vary":"Accept, User-Agent","Profile-Update-Interval":"6"}
    ua=r.headers.get("user-agent","").lower()
    if any(x in ua for x in ("v2ray","clash","nekobox","hiddify","sing-box","shadowrocket","streisand")):
        headers["Subscription-Userinfo"]=subscription_userinfo(client)
    if browser_request:
        base=get_base_url(r)
        page=render_subscription_page(client,links,f"{base}/sub/{token}",f"{base}/sub/{token}/qr",get_client_usage_history(client["id"]))
        return HTMLResponse(page,headers=headers)
    return PlainTextResponse(subscription_text(links),headers=headers)

@app.post("/sub/{token}/feedback")
async def submit_profile_feedback(token:str,r:Request):
    client=active_subscription_client(token)
    if not rate_check(r,"profile-feedback:"+client["id"],limit=30,window=60):
        raise HTTPException(429,"Too many feedback reports")
    body=await r.json()
    if not isinstance(body,dict):
        raise HTTPException(422,"JSON object required")
    carrier=body.get("carrier")
    profile_key=body.get("profile_key")
    result=body.get("result")
    latency_raw=body.get("latency_ms")
    latency_ms=None
    if latency_raw is not None:
        if isinstance(latency_raw,bool) or not isinstance(latency_raw,int) or not 1 <= latency_raw <= 60000:
            raise HTTPException(422,"latency_ms must be an integer between 1 and 60000")
        if result != "ok":
            raise HTTPException(422,"Latency can only be recorded for a successful profile")
        latency_ms=latency_raw
    if carrier not in {"auto","mci","irancell","rightel","wifi"}:
        raise HTTPException(422,"Unsupported carrier")
    if profile_key not in {p["key"] for p in PROFILES}:
        raise HTTPException(422,"Unsupported profile")
    if result not in {"ok","fail"}:
        raise HTTPException(422,"Result must be ok or fail")
    with db() as c:
        c.execute("INSERT INTO profile_feedback(client_id,carrier,profile_key,result,latency_ms,created_at,user_agent) VALUES(?,?,?,?,?,?,?) ON CONFLICT(client_id,carrier,profile_key) DO UPDATE SET result=excluded.result,latency_ms=excluded.latency_ms,created_at=excluded.created_at,user_agent=excluded.user_agent",(client["id"],carrier,profile_key,result,latency_ms,utc_now(),r.headers.get("user-agent","")[:160]))
    return {"ok":True,"message":"نتیجه و در صورت ورود، پینگ اندازه‌گیری‌شده برای پیشنهادهای همین اپراتور ثبت شد."}

@app.get("/sub/{token}/qr")
async def subscription_qr(token:str,r:Request):
    client=active_subscription_client(token)
    url=f"{get_base_url(r)}/sub/{token}"
    qr=qrcode.make(url,image_factory=SvgPathImage,box_size=7,border=2)
    buffer=io.BytesIO(); qr.save(buffer)
    return Response(buffer.getvalue(),media_type="image/svg+xml",headers={"Cache-Control":"no-store","X-Robots-Tag":"noindex, nofollow"})

@app.get("/s/{token}",response_class=HTMLResponse)
async def subscription_page(token:str,r:Request):
    client=active_subscription_client(token)
    links=make_subscription_links(client,r)
    base=get_base_url(r); sub_url=f"{base}/sub/{token}"
    page=render_subscription_page(client,links,sub_url,f"{base}/sub/{token}/qr",get_client_usage_history(client["id"]))
    return HTMLResponse(page,headers={"Cache-Control":"no-store","X-Robots-Tag":"noindex, nofollow","Profile-Update-Interval":"6"})

@app.get("/api/backup/sqlite")
async def backup_database(r:Request):
    require_root(r)
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target=DATA_DIR/("abyss-backup-"+stamp+"-"+uuid.uuid4().hex[:8]+".sqlite3")
    with db() as source:
        dest=sqlite3.connect(target)
        try: source.backup(dest)
        finally: dest.close()
    event("INFO","Administrator created a database backup.")
    return FileResponse(target,media_type="application/vnd.sqlite3",filename=target.name,
        headers={"Cache-Control":"no-store","X-Robots-Tag":"noindex, nofollow"},
        background=BackgroundTask(target.unlink,missing_ok=True))

@app.post("/api/restore")
async def restore_database(r:Request):
    require_root(r); require_csrf(r)
    raw=await r.body()
    if not raw or len(raw)>100*1024*1024: raise HTTPException(413,"Backup must be between 1 byte and 100 MB")
    async with restore_lock:
        candidate=DATA_DIR/(".restore-candidate-"+uuid.uuid4().hex+".sqlite3")
        candidate.write_bytes(raw)
        old=None
        try:
            check=sqlite3.connect(candidate)
            try:
                try:
                    if check.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                        raise HTTPException(422,"Backup database integrity check failed")
                    tables={x[0] for x in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    if not {"admins","clients","settings"}.issubset(tables):
                        raise HTTPException(422,"Incompatible Void backup")
                    required_columns={
                        "admins":{"id","password_hash","password_changed_at"},
                        "clients":{"id","name","client_uuid","sub_token","enabled","created_at"},
                        "settings":{"key","value"},
                    }
                    for table,required in required_columns.items():
                        columns={row[1] for row in check.execute("PRAGMA table_info("+table+")")}
                        if not required.issubset(columns):
                            raise HTTPException(422,"Backup schema is incompatible with this release")
                except sqlite3.DatabaseError as exc:
                    raise HTTPException(422,"Backup is not a valid SQLite database") from exc
            finally:
                check.close()
            stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            old=DATA_DIR/("pre-restore-"+stamp+".sqlite3")
            if DB_PATH.exists():
                src=sqlite3.connect(DB_PATH,timeout=30)
                dst=sqlite3.connect(old,timeout=30)
                try:
                    src.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    src.backup(dst)
                finally:
                    dst.close()
                    src.close()
            candidate.replace(DB_PATH)
            Path(str(DB_PATH)+"-wal").unlink(missing_ok=True)
            Path(str(DB_PATH)+"-shm").unlink(missing_ok=True)
            try:
                init_db()
                await start_xray()
            except Exception:
                # If the restored configuration cannot be applied, put the prior
                # database back while retaining its dated backup for manual recovery.
                if old and old.exists():
                    rollback=DATA_DIR/".restore-rollback.sqlite3"
                    shutil.copy2(old,rollback)
                    rollback.replace(DB_PATH)
                    Path(str(DB_PATH)+"-wal").unlink(missing_ok=True)
                    Path(str(DB_PATH)+"-shm").unlink(missing_ok=True)
                    init_db()
                    try:
                        await start_xray()
                    except Exception as rollback_error:
                        LOG.exception("Xray failed after restoring the previous database: %s",rollback_error)
                raise
            event("WARNING","Database restore completed; a pre-restore database copy was retained.")
            return {"ok":True,"message":"Restore completed; a pre-restore database copy was retained."}
        except HTTPException:
            raise
        except Exception as e:
            LOG.exception("Database restore failed")
            raise HTTPException(500,"Restore failed; previous database retained when available") from e
        finally:
            candidate.unlink(missing_ok=True)

@app.get("/api/resellers")
async def list_resellers(r:Request):
    require_admin(r); owner=owner_id_for(r)
    with db() as c:
        rows=[dict(x) for x in c.execute("SELECT id,username,quota_bytes,enabled,created_at,parent_id FROM resellers ORDER BY created_at DESC")] if owner is None else [dict(x) for x in c.execute("SELECT id,username,quota_bytes,enabled,created_at,parent_id FROM resellers WHERE parent_id=? ORDER BY created_at DESC",(owner,))]
        for row in rows: row["allocated_bytes"]=reseller_allocated(c,row["id"]); row["remaining_bytes"]=row["quota_bytes"]-row["allocated_bytes"]
    return {"resellers":rows}
@app.post("/api/resellers")
async def create_reseller(r:Request):
    require_admin(r); require_csrf(r); body=await r.json(); owner=owner_id_for(r)
    username=str(body.get("username","")).strip(); password=str(body.get("password","")); quota=body.get("quota_gb")
    if not username or len(username)>48 or not username.replace("_","").replace("-","").isalnum() or username=="admin": raise HTTPException(422,"Invalid username")
    if len(password)<14 or len(password)>256 or not any(x.isalpha() for x in password) or not any(x.isdigit() for x in password): raise HTTPException(422,"Password must be at least 14 characters and include letters and numbers")
    if not isinstance(quota,(int,float)) or isinstance(quota,bool) or not 0.1<=quota<=100000: raise HTTPException(422,"Invalid quota allocation")
    quota_bytes=int(float(quota)*1024**3)
    rid=str(uuid.uuid4())
    try:
        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            if owner is not None:
                assert_reseller_chain_enabled(c,owner)
                parent=c.execute("SELECT quota_bytes FROM resellers WHERE id=?",(owner,)).fetchone()
                if quota_bytes>int(parent["quota_bytes"])-reseller_allocated(c,owner):
                    raise HTTPException(422,"Allocation exceeds your remaining quota")
            c.execute("INSERT INTO resellers(id,username,password_hash,quota_bytes,enabled,parent_id,created_at) VALUES(?,?,?,?,1,?,?)",(rid,username,password_hash(password),quota_bytes,owner,utc_now()))
    except sqlite3.IntegrityError: raise HTTPException(409,"Username already exists")
    event("INFO",f"Created reseller {username!r} with quota allocation.")
    return {"id":rid,"username":username,"quota_bytes":quota_bytes}
@app.patch("/api/resellers/{rid}")
async def update_reseller(rid:str,r:Request):
    require_admin(r); require_csrf(r); body=await r.json(); owner=owner_id_for(r)
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        if owner is not None:
            assert_reseller_chain_enabled(c,owner)
        row=c.execute("SELECT * FROM resellers WHERE id=?",(rid,)).fetchone()
        if not row or (owner is not None and row["parent_id"]!=owner): raise HTTPException(404,"Reseller not found")
        updates={}
        if "username" in body:
            username=str(body["username"]).strip()
            if not username or len(username)>48 or not username.replace("_","").replace("-","").isalnum() or username=="admin":
                raise HTTPException(422,"Invalid username")
            updates["username"]=username
        if "password" in body and body["password"] is not None and str(body["password"]):
            password=str(body["password"])
            if len(password)<14 or len(password)>256 or not any(x.isalpha() for x in password) or not any(x.isdigit() for x in password):
                raise HTTPException(422,"Password must be at least 14 characters and include letters and numbers")
            updates["password_hash"]=password_hash(password)
        if "enabled" in body:
            if not isinstance(body["enabled"],bool): raise HTTPException(422,"enabled must be boolean")
            updates["enabled"]=int(body["enabled"])
        if "quota_gb" in body:
            q=body["quota_gb"]
            if not isinstance(q,(int,float)) or isinstance(q,bool) or not 0.1<=q<=100000: raise HTTPException(422,"Invalid quota")
            amount=int(float(q)*1024**3)
            if amount<reseller_allocated(c,rid): raise HTTPException(422,"Cannot lower allocation below already delegated volume")
            if owner is not None:
                siblings=int(c.execute("SELECT COALESCE(SUM(quota_bytes),0) n FROM resellers WHERE parent_id=? AND id<>?",(owner,rid)).fetchone()["n"] or 0)
                clients=int(c.execute("SELECT COALESCE(SUM(quota_bytes),0) n FROM clients WHERE owner_id=?",(owner,)).fetchone()["n"] or 0)
                parent=c.execute("SELECT quota_bytes,enabled FROM resellers WHERE id=?",(owner,)).fetchone()
                if not parent or not parent["enabled"]: raise HTTPException(403,"Parent reseller account is disabled")
                if siblings+clients+amount>int(parent["quota_bytes"]): raise HTTPException(422,"Allocation exceeds parent quota")
            updates["quota_bytes"]=amount
        if not updates: raise HTTPException(422,"No supported changes")
        try:
            # Update keys are added only by the fixed-field validation branches above.
            c.execute("UPDATE resellers SET "+", ".join(k+"=?" for k in updates)+" WHERE id=?",(*updates.values(),rid))  # nosec B608
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409,"Username already exists") from exc
    return {"ok":True}
@app.delete("/api/resellers/{rid}")
async def delete_reseller(rid:str,r:Request):
    require_admin(r); require_csrf(r); owner=owner_id_for(r)
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        row=c.execute("SELECT * FROM resellers WHERE id=?",(rid,)).fetchone()
        if not row or (owner is not None and row["parent_id"]!=owner): raise HTTPException(404,"Reseller not found")
        has_clients=c.execute("SELECT 1 FROM clients WHERE owner_id=? LIMIT 1",(rid,)).fetchone()
        has_children=c.execute("SELECT 1 FROM resellers WHERE parent_id=? LIMIT 1",(rid,)).fetchone()
        if has_clients or has_children or reseller_allocated(c,rid):
            raise HTTPException(409,"Delete this reseller's clients and child resellers before deleting the account")
        c.execute("DELETE FROM resellers WHERE id=?",(rid,))
    return {"ok":True}

@app.get("/health")
async def health():
    with db() as c: c.execute("SELECT 1").fetchone()
    if not Path(XRAY_BIN).exists(): xray_state="not-installed"
    elif xray_proc is None or xray_proc.poll() is not None: xray_state="stopped"
    else: xray_state="running" if await asyncio.to_thread(xray_api_ready) else "api-unavailable"
    # The web process and SQLite are the availability contract. Xray recovers
    # asynchronously, so a short engine outage must not restart the container.
    return JSONResponse({"ok":True,"xray":xray_state},status_code=200)


@app.get("/health/details")
async def health_details():
    with db() as c: c.execute("SELECT 1").fetchone()
    memory=await asyncio.to_thread(read_container_memory)
    if not Path(XRAY_BIN).exists(): xray_state="not-installed"
    elif xray_proc is None or xray_proc.poll() is not None: xray_state="stopped"
    else: xray_state="running" if await asyncio.to_thread(xray_api_ready) else "api-unavailable"
    return JSONResponse({"ok":True,"xray":xray_state,"memory":memory},status_code=200)
@app.exception_handler(Exception)
async def unhandled(r:Request,e:Exception):
    LOG.exception("Unhandled error: %s",e)
    if r.url.path.startswith("/api/"): return JSONResponse({"detail":"Internal server error"},status_code=500)
    return HTMLResponse("<h1>Internal server error</h1>",status_code=500)


@app.post("/api/password")
async def change_password(r: Request):
    require_admin(r)
    require_csrf(r,allow_viewer=True)
    body = await r.json()
    current = str(body.get("current_password", ""))
    new = str(body.get("new_password", ""))
    if len(new) < 14 or len(new) > 256 or not any(ch.isalpha() for ch in new) or not any(ch.isdigit() for ch in new):
        raise HTTPException(400, "New password must be 14–256 characters and include letters and numbers")
    if r.session.get("admin") is True:
        admin_id=r.session.get("admin_id","owner-admin")
        with db() as c:
            row=c.execute("SELECT password_hash FROM panel_admins WHERE id=?",(admin_id,)).fetchone()
            if not row or not verify_password(current,row["password_hash"]):
                raise HTTPException(403,"Current password is incorrect")
            changed=utc_now(); hashed=password_hash(new)
            c.execute("UPDATE panel_admins SET password_hash=?,password_changed_at=? WHERE id=?",(hashed,changed,admin_id))
            if is_root(r):
                c.execute("UPDATE admins SET password_hash=?,password_changed_at=? WHERE id=1",(hashed,changed))
        r.session["admin_password_changed_at"]=changed
        if is_root(r):
            try: (DATA_DIR/"INITIAL_ADMIN_PASSWORD.txt").unlink(missing_ok=True)
            except OSError: event("WARNING","Could not remove the initial administrator password file.")
    else:
        with db() as c:
            row=c.execute("SELECT id,password_hash FROM resellers WHERE id=?",(owner_id_for(r),)).fetchone()
            if not row or not verify_password(current,row["password_hash"]):
                raise HTTPException(403,"Current password is incorrect")
            c.execute("UPDATE resellers SET password_hash=? WHERE id=?",(password_hash(new),owner_id_for(r)))
    event("INFO","Account password changed.")
    return {"ok":True}
# Register the optional platform extension after the core app and helpers are defined.
try:
    from app.extended import install_extended
except ModuleNotFoundError:
    import importlib.util
    _extension_spec = importlib.util.spec_from_file_location("abyss_extended", Path(__file__).with_name("extended.py"))
    _extension_module = importlib.util.module_from_spec(_extension_spec)
    _extension_spec.loader.exec_module(_extension_module)
    install_extended = _extension_module.install_extended
install_extended(app, globals())
@app.get("/api-docs",response_class=HTMLResponse)
async def protected_api_docs(r:Request):
    require_admin(r)
    return HTMLResponse("""<!doctype html><html><head><meta charset="utf-8"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400..800&display=swap" rel="stylesheet"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Void API Docs</title><link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css"><style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head><body style="margin:0;background:#080b12"><div id="swagger-ui"></div><script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script><script>SwaggerUIBundle({url:'/api-docs/openapi.json',dom_id:'#swagger-ui',deepLinking:true,persistAuthorization:false})</script></body></html>""",headers={"Cache-Control":"no-store","X-Robots-Tag":"noindex, nofollow"})

@app.get("/api-docs/redoc",response_class=HTMLResponse)
async def protected_redoc_docs(r:Request):
    require_admin(r)
    return HTMLResponse("""<!doctype html><html><head><meta charset="utf-8"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400..800&display=swap" rel="stylesheet"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Void API Reference</title><style>html,body,button,input,select,textarea{font-family:'Vazirmatn',Tahoma,system-ui,sans-serif}</style></head><body style="margin:0;background:#080b12"><redoc spec-url="/api-docs/openapi.json"></redoc><script src="https://cdn.jsdelivr.net/npm/redoc@2/bundles/redoc.standalone.js"></script></body></html>""",headers={"Cache-Control":"no-store","X-Robots-Tag":"noindex, nofollow"})

@app.get("/api-docs/openapi.json")
async def protected_openapi_schema(r:Request):
    require_admin(r)
    return app.openapi()
