"""Optional Telegram storefront bound to the Void panel's own SQLite/Xray state.

The bot uses Telegram long polling (no webhook, public bot port, user-device
permissions, or external bot hosting). Tokens are stored in the persistent
panel database and never returned by the settings API after save.
"""
from __future__ import annotations

import asyncio
import http.client
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timezone, timedelta
from urllib.parse import urlencode

from fastapi import HTTPException, Request

MENU_BUY = "🛒 خرید سرویس"
MENU_SERVICES = "📦 سرویس‌های من"
MENU_WALLET = "💳 کیف پول"
MENU_REFERRAL = "👥 دعوت دوستان"
MENU_SUPPORT = "🆘 پشتیبانی"
MENU_FAQ = "❓ راهنما و سوالات متداول"

DEFAULT_MENU_LABELS = {
    "buy": MENU_BUY,
    "services": MENU_SERVICES,
    "wallet": MENU_WALLET,
    "referral": MENU_REFERRAL,
    "support": MENU_SUPPORT,
    "faq": MENU_FAQ,
}
DEFAULT_FAQ_TEXT = (
    "راهنمای فروشگاه سرویس\n\n"
    "🛒 خرید سرویس: طرح موردنظرت را انتخاب کن؛ مبلغ از کیف پول کم می‌شود و کانفیگ در بخش سرویس‌های من قرار می‌گیرد.\n"
    "📦 سرویس‌های من: لینک اشتراک، QR جداگانه هر کانفیگ، تمدید و افزایش حجم سرویس‌های خریداری‌شده را می‌بینی.\n"
    "💳 کیف پول: مبلغ شارژ را انتخاب کن، کارت و راهنمای واریز را ببین و رسید عکس یا PDF را بفرست. موجودی فقط پس از تأیید مدیر پرداخت یا Owner افزایش پیدا می‌کند. حداقل شارژ ۵۰٬۰۰۰ تومان است و برداشت نقدی نداریم.\n"
    "👥 دعوت دوستان: لینک اختصاصی خودت را بفرست؛ تعداد ثبت‌نام‌های انجام‌شده با لینک را همین‌جا می‌بینی.\n"
    "🆘 پشتیبانی: پیام یا فایل مشکل را بفرست تا به تیم پشتیبانی برسد.\n\n"
    "برای شروع /start، خرید /buy، سرویس‌ها /services، کیف پول /wallet، دعوت /referral، پشتیبانی /support و راهنما /help یا /faq را بفرست."
)

DEFAULT_BOT_DISPLAY_NAME = "Void"
DEFAULT_BOT_DESCRIPTION = "فروشگاه سرویس {bot_name}؛ طرح‌های فعال را ببین، سرویس بخر، کیف پولت را شارژ کن و لینک اشتراک و QR سرویس‌هایت را مدیریت کن. برای راهنمایی از دستور /help استفاده کن."
DEFAULT_BOT_SHORT_DESCRIPTION = "{bot_name} · خرید سرویس، کیف پول و پشتیبانی"
DEFAULT_WELCOME_MESSAGE = "سلام {name} 👋\nبه {bot_name} خوش آمدی.\nاز دکمه‌های پایین برای دیدن طرح‌ها، خرید، مدیریت سرویس‌ها، شارژ کیف پول یا ارتباط با پشتیبانی استفاده کن.\nراهنمای کامل: /help"
BOT_COMMANDS = [
    {"command": "start", "description": "شروع، ثبت حساب و نمایش منوی اصلی"},
    {"command": "buy", "description": "مشاهده طرح‌های فعال و خرید سرویس"},
    {"command": "services", "description": "مشاهده اشتراک‌ها، تمدید و QR"},
    {"command": "wallet", "description": "مشاهده موجودی و شارژ کیف پول"},
    {"command": "referral", "description": "دریافت لینک دعوت و تعداد معرفی‌ها"},
    {"command": "support", "description": "ارسال پیام به پشتیبانی"},
    {"command": "help", "description": "راهنمای کامل فروشگاه"},
    {"command": "faq", "description": "پاسخ پرسش‌های رایج و راهنمای خرید"},
    {"command": "myid", "description": "نمایش شناسه عددی تلگرام برای ثبت مدیر"},
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _setting(panel, key: str, default: str = "") -> str:
    with panel.db() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return str(row["value"]) if row else default


def _menu_labels(panel=None) -> dict[str, str]:
    labels = dict(DEFAULT_MENU_LABELS)
    if panel is not None:
        try:
            configured = json.loads(_setting(panel, "sales_bot_menu_labels", "{}"))
        except (TypeError, ValueError):
            configured = {}
        if isinstance(configured, dict):
            for key, default in DEFAULT_MENU_LABELS.items():
                value = str(configured.get(key) or default).strip()
                if 2 <= len(value) <= 64 and not any(ch in value for ch in "\r\n"):
                    labels[key] = value
    return labels


def _faq_text(panel) -> str:
    value = _setting(panel, "sales_bot_faq_text", DEFAULT_FAQ_TEXT).strip()
    return value or DEFAULT_FAQ_TEXT


_TELEGRAM_DIGIT_TRANSLATION = str.maketrans(
    "۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩",
    "01234567890123456789",
)


def _normalize_telegram_digits(value: str) -> str:
    return str(value or "").translate(_TELEGRAM_DIGIT_TRANSLATION)


def _parse_admin_ids(value: str) -> list[str]:
    """Validate and normalize the comma/semicolon/newline-separated Telegram admin list."""
    raw=_normalize_telegram_digits(value).replace("،",",").replace("؛",",").replace(";",",").replace(chr(10),",").replace(chr(13),",")
    parts=[item.strip() for item in raw.split(",") if item.strip()]
    if not parts or len(parts)>20 or any(not item.isascii() or not item.isdigit() or not 5<=len(item)<=20 for item in parts):
        raise ValueError("Telegram admin IDs must be 5 to 20 digits each (maximum 20 admins)")
    if len(set(parts)) != len(parts):
        raise ValueError("Telegram admin IDs must be unique across all roles")
    return parts


def _admin_ids(panel) -> list[str]:
    try:
        return _parse_admin_ids(_setting(panel,"sales_bot_admin_id"))
    except ValueError:
        return []


def _admin_role(panel, admin_id: str) -> str:
    admin_ids = _admin_ids(panel)
    if admin_id not in admin_ids:
        return ""
    try:
        roles = json.loads(_setting(panel, "sales_bot_admin_roles", "{}"))
    except (TypeError, ValueError):
        roles = {}
    role = roles.get(admin_id) if isinstance(roles, dict) else None
    if role in {"owner", "payments", "support", "viewer"}:
        return role
    # Keep the legacy single-admin setup working; never silently promote an
    # unassigned member of a multi-admin team to Owner.
    return "owner" if role is None and len(admin_ids) == 1 else "viewer"


def _admin_can(panel, admin_id: str, permission: str) -> bool:
    role = _admin_role(panel, admin_id)
    return role == "owner" or (role == "payments" and permission == "payments") or (role == "support" and permission == "support")


def _admins_for_permission(panel, permission: str) -> list[str]:
    if permission not in {"payments", "support"}:
        return []
    return [admin_id for admin_id in _admin_ids(panel) if _admin_can(panel, admin_id, permission)]


def _admins_with_role(panel, role: str) -> list[str]:
    if role not in {"owner", "payments", "support", "viewer"}:
        return []
    return [admin_id for admin_id in _admin_ids(panel) if _admin_role(panel, admin_id) == role]


def _parse_admin_roles(value: str, admin_ids: list[str]) -> dict[str, str]:
    roles = {}
    for line in str(value or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if "=" not in line:
            raise ValueError("Admin roles must use one Telegram ID=role per line")
        admin_id, role = (part.strip() for part in line.split("=", 1))
        admin_id = _normalize_telegram_digits(admin_id)
        if admin_id not in admin_ids or role not in {"owner", "payments", "support", "viewer"}:
            raise ValueError("Each admin role must reference a configured Telegram ID and a supported role")
        if admin_id in roles:
            raise ValueError("Duplicate Telegram admin role")
        roles[admin_id] = role
    return roles


def _set_setting(panel, key: str, value: str) -> None:
    with panel.db() as conn:
        conn.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )


def _valid_card_number(value: str) -> bool:
    digits = [int(ch) for ch in value]
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _plans(panel) -> list[dict]:
    try:
        values = json.loads(_setting(panel, "sales_bot_plans", "[]"))
    except (TypeError, ValueError):
        return []
    return values if isinstance(values, list) else []


def _init_tables(panel) -> None:
    with panel.db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS sales_bot_users(
            telegram_id TEXT PRIMARY KEY,
            username TEXT NOT NULL DEFAULT '',
            first_name TEXT NOT NULL DEFAULT '',
            wallet_toman INTEGER NOT NULL DEFAULT 0 CHECK(wallet_toman>=0),
            referral_code TEXT NOT NULL UNIQUE,
            referred_by TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sales_bot_referred_by ON sales_bot_users(referred_by);
        CREATE TABLE IF NOT EXISTS sales_bot_payments(
            id TEXT PRIMARY KEY,
            telegram_id TEXT NOT NULL,
            amount_toman INTEGER NOT NULL CHECK(amount_toman>=50000),
            status TEXT NOT NULL CHECK(status IN ('awaiting_receipt','awaiting_review','approved','rejected')),
            receipt_file_id TEXT,
            receipt_kind TEXT,
            rejection_reason TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            reviewed_at TEXT,
            reviewer_id TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_sales_bot_payments_status ON sales_bot_payments(status,created_at);
        CREATE TABLE IF NOT EXISTS sales_bot_ledger(
            id TEXT PRIMARY KEY,
            telegram_id TEXT NOT NULL,
            amount_toman INTEGER NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('topup','purchase','refund')),
            reference TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(kind,reference)
        );
        CREATE INDEX IF NOT EXISTS idx_sales_bot_ledger_user ON sales_bot_ledger(telegram_id,created_at);
        CREATE TABLE IF NOT EXISTS sales_bot_orders(
            id TEXT PRIMARY KEY,
            telegram_id TEXT NOT NULL,
            plan_id TEXT NOT NULL,
            client_id TEXT,
            amount_toman INTEGER NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('creating','completed','failed')),
            source_message_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(telegram_id,source_message_id,plan_id)
        );
        CREATE INDEX IF NOT EXISTS idx_sales_bot_orders_user ON sales_bot_orders(telegram_id,created_at);
        CREATE TABLE IF NOT EXISTS sales_bot_admin_state(
            admin_id TEXT PRIMARY KEY,
            action TEXT NOT NULL,
            target_id TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """)


def _ensure_user(panel, telegram_user: dict, referral_code: str = "") -> dict:
    telegram_id = str(telegram_user.get("id", "")).strip()
    if not telegram_id.isdigit() or len(telegram_id) > 20:
        raise ValueError("Invalid Telegram user id")
    username = str(telegram_user.get("username") or "")[:64]
    first_name = str(telegram_user.get("first_name") or "")[:100]
    with panel.db() as conn:
        row = conn.execute("SELECT * FROM sales_bot_users WHERE telegram_id=?", (telegram_id,)).fetchone()
        if row:
            conn.execute(
                "UPDATE sales_bot_users SET username=?,first_name=? WHERE telegram_id=?",
                (username, first_name, telegram_id),
            )
            return dict(conn.execute("SELECT * FROM sales_bot_users WHERE telegram_id=?", (telegram_id,)).fetchone())
        referred_by = None
        if referral_code:
            inviter = conn.execute(
                "SELECT telegram_id FROM sales_bot_users WHERE referral_code=?",
                (referral_code[:32],),
            ).fetchone()
            if inviter and str(inviter["telegram_id"]) != telegram_id:
                referred_by = str(inviter["telegram_id"])
        code = secrets.token_urlsafe(8).replace("-", "").replace("_", "")[:12]
        while conn.execute("SELECT 1 FROM sales_bot_users WHERE referral_code=?", (code,)).fetchone():
            code = secrets.token_urlsafe(8).replace("-", "").replace("_", "")[:12]
        conn.execute(
            "INSERT INTO sales_bot_users(telegram_id,username,first_name,wallet_toman,referral_code,referred_by,created_at) "
            "VALUES(?,?,?,0,?,?,?)",
            (telegram_id, username, first_name, code, referred_by, _now()),
        )
        return dict(conn.execute("SELECT * FROM sales_bot_users WHERE telegram_id=?", (telegram_id,)).fetchone())


def _api(token: str, method: str, payload: dict | None = None, timeout: int = 20) -> dict:
    connection = http.client.HTTPSConnection("api.telegram.org", timeout=timeout)
    try:
        body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        connection.request(
            "POST",
            f"/bot{token}/{method}",
            body=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        response = connection.getresponse()
        raw = response.read(2 * 1024 * 1024)
        try:
            result = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {"ok": False, "description": "Telegram returned an unreadable response"}
        if response.status != 200 or not isinstance(result, dict):
            return {"ok": False, "description": "Telegram API request failed"}
        return result
    except (OSError, http.client.HTTPException, TimeoutError):
        return {"ok": False, "description": "Telegram API is temporarily unavailable"}
    finally:
        connection.close()


def _updates(token: str, offset: int, timeout: int = 20) -> dict:
    connection = http.client.HTTPSConnection("api.telegram.org", timeout=timeout + 5)
    try:
        query = urlencode({
            "timeout": timeout,
            "offset": offset,
            "allowed_updates": json.dumps(["message", "callback_query"]),
        })
        connection.request("GET", f"/bot{token}/getUpdates?{query}", headers={"Accept": "application/json"})
        response = connection.getresponse()
        raw = response.read(2 * 1024 * 1024)
        try:
            result = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {"ok": False, "result": []}
        return result if isinstance(result, dict) else {"ok": False, "result": []}
    except (OSError, http.client.HTTPException, TimeoutError):
        return {"ok": False, "result": []}
    finally:
        connection.close()


async def _send(token: str, method: str, payload: dict) -> dict:
    return await asyncio.to_thread(_api, token, method, payload, 15)


_ACTIVE_PANEL = None


def _keyboard(panel=None) -> dict:
    labels = _menu_labels(panel if panel is not None else _ACTIVE_PANEL)
    return {
        "keyboard": [
            [{"text": labels["buy"]}, {"text": labels["services"]}],
            [{"text": labels["wallet"]}, {"text": labels["referral"]}],
            [{"text": labels["support"]}, {"text": labels["faq"]}],
        ],
        "resize_keyboard": True,
        "is_persistent": True,
    }


def _format_toman(value: int) -> str:
    return f"{int(value):,} تومان"


def _base_url(panel) -> str:
    configured = str(os.getenv("BASE_URL", "")).strip().rstrip("/")
    if configured.startswith("https://") or configured.startswith("http://"):
        return configured
    domain = str(os.getenv("RAILWAY_PUBLIC_DOMAIN", "")).strip()
    if domain:
        return "https://" + domain
    return ""


async def _send_menu(token: str, chat_id: str, text: str = "به فروشگاه سرویس خوش آمدی.") -> None:
    await _send(token, "sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "reply_markup": _keyboard(),
        "disable_web_page_preview": True,
    })


def _bot_display_name(panel) -> str:
    value = _setting(panel, "sales_bot_display_name", DEFAULT_BOT_DISPLAY_NAME).strip()
    return value or DEFAULT_BOT_DISPLAY_NAME


def _render_bot_name(template: str, panel) -> str:
    return str(template or "").replace("{bot_name}", _bot_display_name(panel))


async def _sync_bot_profile(token: str, panel) -> bool:
    """Publish the customer-selected bot name, profile, commands and descriptions in Telegram."""
    bot_name = _bot_display_name(panel)
    description_template = _setting(panel, "sales_bot_bot_description", DEFAULT_BOT_DESCRIPTION).strip() or DEFAULT_BOT_DESCRIPTION
    short_description_template = _setting(panel, "sales_bot_bot_short_description", DEFAULT_BOT_SHORT_DESCRIPTION).strip() or DEFAULT_BOT_SHORT_DESCRIPTION
    description = _render_bot_name(description_template, panel)
    short_description = _render_bot_name(short_description_template, panel)
    methods = (
        ("setMyName", {"name": bot_name}),
        ("setMyDescription", {"description": description}),
        ("setMyShortDescription", {"short_description": short_description}),
        ("setMyCommands", {"commands": BOT_COMMANDS}),
    )
    success = True
    for method, payload in methods:
        try:
            result = await asyncio.to_thread(_api, token, method, payload, 12)
        except Exception as exc:
            result = {"ok": False, "description": str(exc)}
        if not isinstance(result, dict) or result.get("ok") is not True:
            success = False
            detail = str(result.get("description") if isinstance(result, dict) else "Telegram API returned an invalid response")[:120]
            panel.event("WARNING", f"Telegram bot profile update ({method}) failed: {detail}")
    return success


def _welcome_text(panel, first_name: str) -> str:
    template = _setting(panel, "sales_bot_welcome_message", DEFAULT_WELCOME_MESSAGE).strip() or DEFAULT_WELCOME_MESSAGE
    template = _render_bot_name(template, panel)
    return template.replace("{name}", str(first_name or "دوست عزیز")[:64])


async def _create_plan_client(panel, telegram_id: str, plan: dict, source_message_id: int) -> dict:
    plan_id = str(plan["id"])
    order_id = uuid.uuid4().hex
    client_id = str(uuid.uuid4())
    client_uuid = str(uuid.uuid4())
    sub_token = secrets.token_urlsafe(32)
    price = int(plan["price_toman"])
    quota_bytes = int(plan["volume_gb"]) * 1024**3
    days = int(plan["duration_days"])
    expires = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds")
    name = f"TG-{telegram_id[-10:]}-{secrets.token_hex(2)}"
    created = _now()

    with panel.db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT * FROM sales_bot_orders WHERE telegram_id=? AND source_message_id=? AND plan_id=?",
            (telegram_id, source_message_id, plan_id),
        ).fetchone()
        if existing:
            if existing["status"] == "completed":
                row = conn.execute("SELECT sub_token,name,id FROM clients WHERE id=?", (existing["client_id"],)).fetchone()
                return {"ok": True, "duplicate": True, "order": dict(existing), "client": dict(row) if row else None}
            return {"ok": False, "error": "این درخواست قبلاً ثبت شده است؛ وضعیت سفارش را از پشتیبانی بپرس."}

        user = conn.execute(
            "SELECT wallet_toman FROM sales_bot_users WHERE telegram_id=?",
            (telegram_id,),
        ).fetchone()
        if not user:
            return {"ok": False, "error": "حساب کیف پول پیدا نشد؛ دوباره /start را بزن."}
        balance = int(user["wallet_toman"] or 0)
        if balance < price:
            return {"ok": False, "insufficient": True, "balance": balance, "price": price}

        conn.execute(
            "INSERT INTO sales_bot_orders(id,telegram_id,plan_id,amount_toman,status,source_message_id,created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (order_id, telegram_id, plan_id, price, "creating", source_message_id, created),
        )
        conn.execute(
            "UPDATE sales_bot_users SET wallet_toman=wallet_toman-? WHERE telegram_id=? AND wallet_toman>=?",
            (price, telegram_id, price),
        )
        conn.execute(
            "INSERT INTO sales_bot_ledger(id,telegram_id,amount_toman,kind,reference,created_at) VALUES(?,?,?,?,?,?)",
            (uuid.uuid4().hex, telegram_id, -price, "purchase", order_id, created),
        )
        selected_profiles = plan.get("profiles") or None
        profile_keys = json.dumps(selected_profiles, separators=(",", ":")) if selected_profiles else None
        service_note = str(plan.get("description") or f"Telegram bot purchase {order_id[:8]}")[:300]
        conn.execute(
            "INSERT INTO clients(id,name,client_uuid,sub_token,enabled,created_at,note,expires_at,quota_bytes,used_bytes,owner_id,profile_keys) "
            "VALUES(?,?,?,?,1,?,?,?,?,0,NULL,?)",
            (client_id, name, client_uuid, sub_token, created, service_note, expires, quota_bytes, profile_keys),
        )
        conn.execute("UPDATE sales_bot_orders SET client_id=? WHERE id=?", (client_id, order_id))

    try:
        # Reuse the panel's own validation, config generation, and supervised Xray restart.
        await panel.start_xray()
    except Exception as exc:
        with panel.db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM clients WHERE id=?", (client_id,))
            conn.execute("UPDATE sales_bot_users SET wallet_toman=wallet_toman+? WHERE telegram_id=?", (price, telegram_id))
            conn.execute(
                "INSERT OR IGNORE INTO sales_bot_ledger(id,telegram_id,amount_toman,kind,reference,created_at) VALUES(?,?,?,?,?,?)",
                (uuid.uuid4().hex, telegram_id, price, "refund", order_id, _now()),
            )
            conn.execute("UPDATE sales_bot_orders SET status='failed' WHERE id=?", (order_id,))
        try:
            await panel.start_xray()
        except Exception as recovery_error:
            panel.event("ERROR", f"Sales-bot rollback Xray restart failed: {recovery_error}")
        panel.event("ERROR", f"Sales-bot client creation rolled back: {str(exc)[:180]}")
        return {"ok": False, "error": "ساخت کانفیگ با خطا روبه‌رو شد؛ مبلغ به کیف پول برگشت."}

    with panel.db() as conn:
        conn.execute("UPDATE sales_bot_orders SET status='completed' WHERE id=? AND status='creating'", (order_id,))
    panel.event("INFO", f"Sales-bot created client {client_id[:8]} for Telegram user {telegram_id[-6:]}.")
    return {"ok": True, "duplicate": False, "order": {"id": order_id}, "client": {"id": client_id, "name": name, "sub_token": sub_token}}


async def _adjust_service(panel, telegram_id: str, client_id: str, plan: dict, action: str, source_message_id: int) -> dict:
    if action not in {"renew", "quota"}:
        return {"ok": False, "error": "نوع عملیات معتبر نیست."}
    order_id = uuid.uuid4().hex
    order_plan_id = action + "_" + str(plan["id"])
    price = int(plan["price_toman"])
    now = _now()
    old_expiry = None
    old_quota = None
    with panel.db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT * FROM sales_bot_orders WHERE telegram_id=? AND source_message_id=? AND plan_id=?",
            (telegram_id, source_message_id, order_plan_id),
        ).fetchone()
        if existing:
            return {"ok": False, "error": "این عملیات از همین پیام قبلاً ثبت شده است."}
        client = conn.execute(
            "SELECT c.id,c.expires_at,c.quota_bytes,c.enabled FROM clients c "
            "JOIN sales_bot_orders o ON o.client_id=c.id "
            "WHERE c.id=? AND o.telegram_id=? AND o.status='completed' LIMIT 1",
            (client_id, telegram_id),
        ).fetchone()
        user = conn.execute("SELECT wallet_toman FROM sales_bot_users WHERE telegram_id=?", (telegram_id,)).fetchone()
        if not client or not user:
            return {"ok": False, "error": "سرویس یا کیف پول متعلق به این حساب نیست."}
        if not bool(client["enabled"]):
            return {"ok": False, "error": "این سرویس غیرفعال است؛ برای فعال‌سازی دوباره با مدیر تماس بگیر."}
        balance = int(user["wallet_toman"] or 0)
        if balance < price:
            return {"ok": False, "insufficient": True, "balance": balance, "price": price}
        old_expiry = client["expires_at"]
        old_quota = client["quota_bytes"]
        if action == "quota" and old_quota is None:
            return {"ok": False, "error": "این سرویس حجم نامحدود دارد و افزایش حجم برایش لازم نیست."}
        if action == "renew":
            expiry = None
            if old_expiry:
                try:
                    expiry = datetime.fromisoformat(str(old_expiry).replace("Z", "+00:00"))
                except ValueError:
                    return {"ok": False, "error": "تاریخ انقضای فعلی معتبر نیست؛ ابتدا سرویس را از پنل بررسی کن."}
            base = expiry if expiry and expiry > datetime.now(timezone.utc) else datetime.now(timezone.utc)
            new_expiry = (base + timedelta(days=int(plan["duration_days"]))).isoformat(timespec="seconds")
            conn.execute("UPDATE clients SET expires_at=? WHERE id=?", (new_expiry, client_id))
        else:
            new_quota = int(old_quota) + int(plan["volume_gb"]) * 1024**3
            conn.execute("UPDATE clients SET quota_bytes=? WHERE id=?", (new_quota, client_id))
        conn.execute(
            "INSERT INTO sales_bot_orders(id,telegram_id,plan_id,client_id,amount_toman,status,source_message_id,created_at) "
            "VALUES(?,?,?,?,?,'creating',?,?)",
            (order_id, telegram_id, order_plan_id, client_id, price, source_message_id, now),
        )
        conn.execute("UPDATE sales_bot_users SET wallet_toman=wallet_toman-? WHERE telegram_id=? AND wallet_toman>=?", (price, telegram_id, price))
        conn.execute(
            "INSERT INTO sales_bot_ledger(id,telegram_id,amount_toman,kind,reference,created_at) VALUES(?,?,?,?,?,?)",
            (uuid.uuid4().hex, telegram_id, -price, "purchase", order_id, now),
        )
    try:
        await panel.start_xray()
    except Exception as exc:
        with panel.db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE clients SET expires_at=?,quota_bytes=? WHERE id=?", (old_expiry, old_quota, client_id))
            conn.execute("UPDATE sales_bot_users SET wallet_toman=wallet_toman+? WHERE telegram_id=?", (price, telegram_id))
            conn.execute(
                "INSERT OR IGNORE INTO sales_bot_ledger(id,telegram_id,amount_toman,kind,reference,created_at) VALUES(?,?,?,?,?,?)",
                (uuid.uuid4().hex, telegram_id, price, "refund", order_id, _now()),
            )
            conn.execute("UPDATE sales_bot_orders SET status='failed' WHERE id=?", (order_id,))
        try:
            await panel.start_xray()
        except Exception as recovery_error:
            panel.event("ERROR", f"Sales-bot adjustment rollback failed: {str(recovery_error)[:160]}")
        panel.event("ERROR", f"Sales-bot adjustment rolled back: {str(exc)[:160]}")
        return {"ok": False, "error": "اعمال تغییر در هسته ناموفق بود؛ مبلغ به کیف پول برگشت."}
    with panel.db() as conn:
        conn.execute("UPDATE sales_bot_orders SET status='completed' WHERE id=? AND status='creating'", (order_id,))
    return {"ok": True, "message": "تمدید سرویس با موفقیت انجام شد." if action == "renew" else "حجم سرویس با موفقیت افزایش یافت."}


def _approve_payment(panel, payment_id: str, reviewer_id: str) -> tuple[bool, str]:
    with panel.db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        payment = conn.execute("SELECT * FROM sales_bot_payments WHERE id=?", (payment_id,)).fetchone()
        if not payment:
            return False, "درخواست پرداخت پیدا نشد."
        if payment["status"] == "approved":
            return False, "این رسید قبلاً تأیید شده است."
        if payment["status"] != "awaiting_review" or not payment["receipt_file_id"]:
            return False, "رسید در وضعیت قابل تأیید نیست."
        changed = conn.execute(
            "UPDATE sales_bot_payments SET status='approved',reviewed_at=?,reviewer_id=? WHERE id=? AND status='awaiting_review'",
            (_now(), reviewer_id, payment_id),
        ).rowcount
        if changed != 1:
            return False, "وضعیت رسید هم‌زمان تغییر کرده است؛ دوباره فهرست را بررسی کن."
        conn.execute(
            "UPDATE sales_bot_users SET wallet_toman=wallet_toman+? WHERE telegram_id=?",
            (int(payment["amount_toman"]), payment["telegram_id"]),
        )
        conn.execute(
            "INSERT INTO sales_bot_ledger(id,telegram_id,amount_toman,kind,reference,created_at) VALUES(?,?,?,?,?,?)",
            (uuid.uuid4().hex, payment["telegram_id"], int(payment["amount_toman"]), "topup", payment_id, _now()),
        )
        return True, f"رسید تأیید شد؛ {_format_toman(payment['amount_toman'])} به کیف پول اضافه شد."


def _reject_payment(panel, payment_id: str, reviewer_id: str, reason: str) -> tuple[bool, str, str | None]:
    reason = str(reason or "").strip()[:300]
    if not reason:
        return False, "دلیل رد رسید را بنویس.", None
    with panel.db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        payment = conn.execute("SELECT * FROM sales_bot_payments WHERE id=?", (payment_id,)).fetchone()
        if not payment:
            return False, "درخواست پرداخت پیدا نشد.", None
        if payment["status"] != "awaiting_review":
            return False, "این رسید قبلاً بررسی شده است.", None
        changed = conn.execute(
            "UPDATE sales_bot_payments SET status='rejected',rejection_reason=?,reviewed_at=?,reviewer_id=? "
            "WHERE id=? AND status='awaiting_review'",
            (reason, _now(), reviewer_id, payment_id),
        ).rowcount
        if changed != 1:
            return False, "وضعیت رسید هم‌زمان تغییر کرده است.", None
        return True, "رسید رد شد.", str(payment["telegram_id"])


def _payment_create(panel, telegram_id: str, amount: int) -> str:
    payment_id = uuid.uuid4().hex
    with panel.db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        # A user can keep only one unreceipted top-up request at a time.
        # Starting a new amount retires the old request so a receipt cannot
        # accidentally be attached to the wrong amount.
        conn.execute(
            "UPDATE sales_bot_payments SET status='rejected',rejection_reason='Superseded by a newer top-up request',reviewed_at=? "
            "WHERE telegram_id=? AND status='awaiting_receipt'",
            (_now(), telegram_id),
        )
        conn.execute(
            "INSERT INTO sales_bot_payments(id,telegram_id,amount_toman,status,created_at) VALUES(?,?,?,'awaiting_receipt',?)",
            (payment_id, telegram_id, amount, _now()),
        )
    return payment_id


async def _notify_admin_receipt(panel, token: str, payment: dict) -> bool:
    payment_admin_ids = _admins_for_permission(panel, "payments")
    viewer_admin_ids = _admins_with_role(panel, "viewer")
    if not payment_admin_ids and not viewer_admin_ids:
        return False
    caption = (
        "رسید جدید شارژ کیف پول\n"
        f"کاربر تلگرام: {payment['telegram_id']}\n"
        f"مبلغ درخواستی: {_format_toman(payment['amount_toman'])}\n"
        f"شناسه: {payment['id'][:12]}"
    )
    markup = {"inline_keyboard": [[
        {"text": "✅ تأیید و شارژ کیف پول", "callback_data": "pay:ok:" + payment["id"]},
        {"text": "❌ رد رسید", "callback_data": "pay:no:" + payment["id"]},
    ]]}
    delivered = 0
    for admin_id in payment_admin_ids:
        payload = {"chat_id": admin_id, "caption": caption, "reply_markup": markup}
        if payment.get("receipt_kind") == "photo":
            payload["photo"] = payment["receipt_file_id"]
            method = "sendPhoto"
        else:
            payload["document"] = payment["receipt_file_id"]
            method = "sendDocument"
        try:
            result = await _send(token, method, payload)
        except Exception as exc:
            panel.event("WARNING", f"Sales-bot receipt delivery failed for admin …{admin_id[-4:]}: {str(exc)[:120]}")
            continue
        if isinstance(result,dict) and result.get("ok") is True:
            delivered += 1
    # Viewers receive read-only receipt notifications, without approve/reject controls.
    for admin_id in viewer_admin_ids:
        payload = {"chat_id": admin_id, "caption": caption + "\n\nفقط مشاهده · بدون امکان تأیید یا رد."}
        if payment.get("receipt_kind") == "photo":
            payload["photo"] = payment["receipt_file_id"]
            method = "sendPhoto"
        else:
            payload["document"] = payment["receipt_file_id"]
            method = "sendDocument"
        try:
            result = await _send(token, method, payload)
        except Exception as exc:
            panel.event("WARNING", f"Sales-bot viewer receipt notification failed for admin …{admin_id[-4:]}: {str(exc)[:120]}")
            continue
        if isinstance(result, dict) and result.get("ok") is True:
            delivered += 1
    return delivered > 0

async def _handle_message(panel, token: str, message: dict) -> None:
    chat = message.get("chat") or {}
    if chat.get("type") != "private":
        return
    chat_id = str(chat.get("id", ""))
    user = message.get("from") or {}
    text = str(message.get("text") or "").strip()
    command = text.partition(" ")[0].split("@", 1)[0].lower()
    admin_ids = _admin_ids(panel)

    # Let the first administrator discover their numeric ID before the bot is fully configured.
    if command == "/myid":
        await _send(token, "sendMessage", {
            "chat_id": chat_id,
            "text": "شناسه عددی تلگرام شما:\n" + chat_id + "\n\nاین عدد را کپی کن و در پنل، بخش Owner قرار بده؛ سپس تنظیمات را ذخیره کن.",
            "reply_markup": {"remove_keyboard": True},
            "disable_web_page_preview": True,
        })
        return
    if not admin_ids:
        await _send(token, "sendMessage", {
            "chat_id": chat_id,
            "text": "بات هنوز راه‌اندازی نشده است. برای ثبت مدیر اصلی، فرمان /myid را بفرست و شناسه‌ای را که دریافت می‌کنی در فیلد Owner پنل ثبت کن.",
            "disable_web_page_preview": True,
        })
        return

    start_referral_code = ""
    if command == "/start":
        start_payload = text.partition(" ")[2].strip()
        if start_payload.startswith("ref_"):
            start_referral_code = start_payload[4:][:32]
    try:
        account = _ensure_user(panel, user, start_referral_code)
    except ValueError:
        return
    telegram_id = str(user.get("id") or chat_id)
    is_admin = chat_id in admin_ids
    can_pay = _admin_can(panel, chat_id, "payments")
    can_support = _admin_can(panel, chat_id, "support")

    # Administrator rejection reasons are consumed only in the configured private admin chat.
    if is_admin:
        with panel.db() as conn:
            state = conn.execute("SELECT * FROM sales_bot_admin_state WHERE admin_id=?", (chat_id,)).fetchone()
        if state and ((state["action"] == "reject_payment" and not can_pay) or (state["action"] == "reply_user" and not can_support)):
            with panel.db() as conn:
                conn.execute("DELETE FROM sales_bot_admin_state WHERE admin_id=?", (chat_id,))
            await _send_menu(token, chat_id, "سطح دسترسی این مدیر برای این عملیات کافی نیست.")
            return
        if state and state["action"] in {"reject_payment", "reply_user"}:
            if text.lower() in {"/cancel", "لغو"}:
                with panel.db() as conn:
                    conn.execute("DELETE FROM sales_bot_admin_state WHERE admin_id=?", (chat_id,))
                await _send_menu(token, chat_id, "عملیات لغو شد.")
                return
            if state["action"] == "reject_payment":
                ok, note, customer_id = _reject_payment(panel, state["target_id"], chat_id, text)
                with panel.db() as conn:
                    conn.execute("DELETE FROM sales_bot_admin_state WHERE admin_id=?", (chat_id,))
                await _send_menu(token, chat_id, note)
                if ok and customer_id:
                    await _send(token, "sendMessage", {
                        "chat_id": customer_id,
                        "text": "رسید شارژ کیف پول رد شد. دلیل: " + text[:300],
                        "reply_markup": _keyboard(),
                    })
                return
            target = state["target_id"]
            with panel.db() as conn:
                conn.execute("DELETE FROM sales_bot_admin_state WHERE admin_id=?", (chat_id,))
            await _send(token, "sendMessage", {
                "chat_id": target,
                "text": "پشتیبانی: " + text[:2500],
                "reply_markup": _keyboard(),
            })
            await _send_menu(token, chat_id, "پاسخ برای کاربر ارسال شد.")
            return
        if can_support and text.startswith("/reply "):
            parts = text.split(" ", 2)
            if len(parts) == 3 and parts[1].isdigit() and parts[2].strip():
                await _send(token, "sendMessage", {
                    "chat_id": parts[1],
                    "text": "پاسخ پشتیبانی: " + parts[2][:2500],
                    "reply_markup": _keyboard(),
                })
                await _send_menu(token, chat_id, "پاسخ برای کاربر ارسال شد.")
                return

    if command == "/start":
        await _send_menu(token, chat_id, _welcome_text(panel, account.get("first_name") or "دوست عزیز"))
        return

    menu_labels = _menu_labels(panel)
    if command in {"/help", "/faq"} or text == menu_labels["faq"]:
        await _send_menu(token, chat_id, _faq_text(panel))
        return
    text = {
        "/buy": menu_labels["buy"],
        "/services": menu_labels["services"],
        "/wallet": menu_labels["wallet"],
        "/referral": menu_labels["referral"],
        "/support": menu_labels["support"],
        "/faq": menu_labels["faq"],
    }.get(command, text)

    if text == menu_labels["buy"]:
        plans = _plans(panel)
        if not plans:
            await _send_menu(token, chat_id, "فعلاً هیچ طرح فروشی در پنل تعریف نشده است.")
            return
        buttons = []
        for plan in plans:
            details = str(plan.get("description") or "").strip()
            if plan.get("profiles"):
                details = (details + " · " if details else "") + "پروفایل‌ها: " + ", ".join(plan["profiles"])
            label = f"{plan['name']} · {_format_toman(plan['price_toman'])}" + (f" · {details}" if details else "")
            buttons.append([{"text": label[:60], "callback_data": "buy:" + plan["id"]}])
        await _send(token, "sendMessage", {
            "chat_id": chat_id,
            "text": "طرح موردنظرت را انتخاب کن. جزئیات هر طرح زیر دکمه آن آمده است؛ خرید از موجودی کیف پول انجام می‌شود.",
            "reply_markup": {"inline_keyboard": buttons},
        })
        return

    if text == menu_labels["services"]:
        with panel.db() as conn:
            rows = conn.execute(
                "SELECT c.id,c.name,c.sub_token,c.expires_at,c.quota_bytes,c.used_bytes,c.enabled,MAX(o.created_at) AS created_at "
                "FROM sales_bot_orders o JOIN clients c ON c.id=o.client_id "
                "WHERE o.telegram_id=? AND o.status='completed' "
                "GROUP BY c.id,c.name,c.sub_token,c.expires_at,c.quota_bytes,c.used_bytes,c.enabled "
                "ORDER BY created_at DESC LIMIT 10",
                (chat_id,),
            ).fetchall()
        if not rows:
            await _send_menu(token, chat_id, "هنوز سرویسی از طریق این بات خریداری نکرده‌ای.")
            return
        base = _base_url(panel)
        lines = []
        buttons = []
        for row in rows:
            used = int(row["used_bytes"] or 0) / 1024**3
            quota_bytes = row["quota_bytes"]
            quota_display = (
                f"{used:.2f}/{int(quota_bytes) / 1024**3:.2f} GB"
                if quota_bytes is not None
                else f"{used:.2f} GB از نامحدود"
            )
            expires = str(row["expires_at"] or "بدون انقضا")[:10]
            state = "فعال" if row["enabled"] else "غیرفعال"
            url = (base + "/s/" + str(row["sub_token"])) if base else "/s/" + str(row["sub_token"])
            lines.append(f"• {row['name']} · {state}\nمصرف: {quota_display} · اعتبار تا: {expires}\nاشتراک: {url}")
            if row["enabled"]:
                buttons.append([
                    {"text": "تمدید · " + str(row["name"])[:25], "callback_data": "adjust:renew:" + str(row["id"])},
                    {"text": "افزایش حجم · " + str(row["name"])[:20], "callback_data": "adjust:quota:" + str(row["id"])},
                ])
            qr_url = (base + "/sub/" + str(row["sub_token"]) + "/qr") if base else ("/sub/" + str(row["sub_token"]) + "/qr")
            buttons.append([{"text": "نمایش QR · " + str(row["name"])[:24], "url": qr_url}])
        await _send(token, "sendMessage", {
            "chat_id": chat_id,
            "text": "\n\n".join(lines),
            "reply_markup": {"inline_keyboard": buttons},
            "disable_web_page_preview": True,
        })
        await _send_menu(token, chat_id, "برای تمدید یا افزایش حجم، سرویس را از دکمه‌های بالا انتخاب کن.")
        return

    if text == menu_labels["wallet"]:
        with panel.db() as conn:
            row = conn.execute("SELECT wallet_toman FROM sales_bot_users WHERE telegram_id=?", (chat_id,)).fetchone()
        balance = int(row["wallet_toman"] or 0) if row else 0
        await _send(token, "sendMessage", {
            "chat_id": chat_id,
            "text": f"موجودی فعلی: {_format_toman(balance)}\nموجودی فقط برای خرید سرویس مصرف می‌شود و برداشت نقدی ندارد.\nحداقل شارژ: ۵۰٬۰۰۰ تومان",
            "reply_markup": {"inline_keyboard": [
                [{"text": "۵۰ هزار تومان", "callback_data": "dep:50000"}, {"text": "۱۰۰ هزار تومان", "callback_data": "dep:100000"}],
                [{"text": "۲۰۰ هزار تومان", "callback_data": "dep:200000"}, {"text": "۵۰۰ هزار تومان", "callback_data": "dep:500000"}],
            ]},
        })
        return

    if text == menu_labels["referral"]:
        with panel.db() as conn:
            count = conn.execute("SELECT COUNT(*) n FROM sales_bot_users WHERE referred_by=?", (chat_id,)).fetchone()["n"]
        username = _setting(panel, "sales_bot_username").lstrip("@")
        link = f"https://t.me/{username}?start=ref_{account['referral_code']}" if username else f"کد دعوت: {account['referral_code']}"
        await _send_menu(token, chat_id, f"لینک دعوت:\n{link}\nتعداد ثبت‌نام‌های معرفی‌شده: {count}\nپاداش نقدی یا برداشت از این بخش فعال نیست.")
        return

    if text == menu_labels["support"]:
        await _send_menu(token, chat_id, "پیام یا مشکل خودت را همین‌جا بنویس؛ به مدیر ارسال می‌شود. کانال رسمی: https://t.me/AbyssTunnel")
        return

    # A user may attach a receipt as a photo or an image document after choosing a top-up.
    photos = message.get("photo") or []
    document = message.get("document") or {}
    receipt_file_id = None
    receipt_kind = None
    if photos:
        receipt_file_id = str(max(photos, key=lambda item: int(item.get("file_size") or 0)).get("file_id") or "")
        receipt_kind = "photo"
    elif document and (
        str(document.get("mime_type") or "").startswith("image/")
        or str(document.get("mime_type") or "").lower() == "application/pdf"
    ):
        receipt_file_id = str(document.get("file_id") or "")
        receipt_kind = "document"

    if receipt_file_id:
        duplicate_receipt = None
        with panel.db() as conn:
            # Serialize receipt assignment so the same Telegram file cannot be
            # attached to two different top-ups, including across user accounts.
            conn.execute("BEGIN IMMEDIATE")
            duplicate_receipt = conn.execute(
                "SELECT id,status FROM sales_bot_payments "
                "WHERE receipt_file_id=? AND status IN ('awaiting_review','approved') LIMIT 1",
                (receipt_file_id,),
            ).fetchone()
            pending = None if duplicate_receipt else conn.execute(
                "SELECT * FROM sales_bot_payments WHERE telegram_id=? AND status='awaiting_receipt' ORDER BY created_at DESC LIMIT 1",
                (chat_id,),
            ).fetchone()
            if pending:
                changed = conn.execute(
                    "UPDATE sales_bot_payments SET status='awaiting_review',receipt_file_id=?,receipt_kind=? "
                    "WHERE id=? AND status='awaiting_receipt'",
                    (receipt_file_id, receipt_kind, pending["id"]),
                ).rowcount
                payment = dict(conn.execute("SELECT * FROM sales_bot_payments WHERE id=?", (pending["id"],)).fetchone()) if changed == 1 else None
            else:
                payment = None
        if duplicate_receipt:
            await _send_menu(
                token,
                chat_id,
                "این فایل رسید قبلاً برای یک درخواست دیگر ثبت شده است؛ برای جلوگیری از ثبت تکراری، رسید یکتای همان پرداخت را ارسال کن.",
            )
            return
        if not payment:
            await _send_menu(token, chat_id, "درخواست شارژ منتظری پیدا نشد. ابتدا از بخش کیف پول مبلغ را انتخاب کن.")
            return
        try:
            notified = await _notify_admin_receipt(panel, token, payment)
        except Exception as exc:
            panel.event("WARNING", f"Sales-bot receipt notification failed: {str(exc)[:160]}")
            notified = False
        if not notified:
            with panel.db() as conn:
                conn.execute(
                    "UPDATE sales_bot_payments SET status='awaiting_receipt',receipt_file_id=NULL,receipt_kind=NULL "
                    "WHERE id=? AND status='awaiting_review'",
                    (payment["id"],),
                )
            await _send_menu(
                token,
                chat_id,
                "ارسال رسید برای مدیر ناموفق شد؛ رسید ثبت نهایی نشد. تنظیمات بات را با پشتیبانی بررسی کن و سپس رسید را دوباره بفرست.",
            )
            return
        await _send_menu(token, chat_id, "رسید برای مدیر ارسال شد. پس از بررسی، نتیجه در همین چت اعلام می‌شود.")
        return

    if is_admin:
        await _send_menu(token, chat_id, "برای پاسخ به کاربر، از دکمه پاسخ روی پیام او استفاده کن.")
    elif _admins_for_permission(panel, "support") or _admins_with_role(panel, "viewer"):
        username = str(user.get("username") or "بدون نام کاربری")[:64]
        first_name = str(user.get("first_name") or "")[:80]
        body = text[:2500] if text else "[پیام غیرمتنی]"
        support_admin_ids = _admins_for_permission(panel, "support")
        viewer_admin_ids = _admins_with_role(panel, "viewer")
        for admin_id in [*support_admin_ids, *viewer_admin_ids]:
            try:
                payload = {
                    "chat_id": admin_id,
                    "text": f"پیام پشتیبانی جدید\nکاربر: {first_name} (@{username})\nشناسه: {telegram_id}\n\n{body}",
                }
                if admin_id in support_admin_ids:
                    payload["reply_markup"] = {"inline_keyboard": [[{"text": "پاسخ به کاربر", "callback_data": "support:reply:" + telegram_id}]]}
                else:
                    payload["text"] += "\n\nفقط مشاهده · برای پاسخ، مدیر پشتیبانی اقدام می‌کند."
                await _send(token, "sendMessage", payload)
            except Exception as exc:
                panel.event("WARNING", f"Sales-bot support delivery failed for admin …{admin_id[-4:]}: {str(exc)[:120]}")
        await _send_menu(token, chat_id, "پیامت برای مدیران ارسال شد.")
    else:
        await _send_menu(token, chat_id, "از دکمه‌های منو استفاده کن.")


async def _handle_callback(panel, token: str, callback: dict) -> None:
    callback_id = str(callback.get("id") or "")
    user = callback.get("from") or {}
    telegram_id = str(user.get("id") or "")
    message = callback.get("message") or {}
    chat = message.get("chat") or {}
    chat_id = str(chat.get("id") or "")
    message_id = int(message.get("message_id") or 0)
    data = str(callback.get("data") or "")
    admin_ids = _admin_ids(panel)
    is_admin = chat_id in admin_ids
    can_pay = _admin_can(panel, chat_id, "payments")
    can_support = _admin_can(panel, chat_id, "support")
    await _send(token, "answerCallbackQuery", {"callback_query_id": callback_id})
    if not admin_ids:
        await _send(token, "sendMessage", {
            "chat_id": chat_id,
            "text": "بات هنوز راه‌اندازی نشده است. ابتدا یک Owner در تنظیمات پنل ثبت کن.",
        })
        return

    if data.startswith("adjust:") and chat.get("type") == "private":
        parts = data.split(":")
        if len(parts) == 3 and parts[1] in {"renew", "quota"} and parts[2]:
            client_id = parts[2]
            with panel.db() as conn:
                owned = conn.execute(
                    "SELECT 1 FROM sales_bot_orders WHERE client_id=? AND telegram_id=? AND status='completed' LIMIT 1",
                    (client_id, telegram_id),
                ).fetchone()
            if not owned:
                await _send_menu(token, chat_id, "این سرویس متعلق به حساب تلگرام تو نیست.")
                return
            plans = _plans(panel)
            if not plans:
                await _send_menu(token, chat_id, "هیچ طرحی برای تمدید یا افزایش حجم تعریف نشده است.")
                return
            prefix = parts[1]
            title = "مدت تمدید" if prefix == "renew" else "حجم افزوده"
            buttons = [[
                {"text": f"{plan['name']} · {_format_toman(plan['price_toman'])}",
                 "callback_data": prefix + ":" + client_id + ":" + plan["id"]}
            ] for plan in plans]
            await _send(token, "sendMessage", {
                "chat_id": chat_id,
                "text": f"طرح {title} را انتخاب کن.",
                "reply_markup": {"inline_keyboard": buttons},
            })
        return

    if data.startswith("renew:") or data.startswith("quota:"):
        parts = data.split(":")
        if len(parts) == 3 and parts[1] and parts[2] and chat.get("type") == "private":
            action, client_id, plan_id = parts
            plan = next((item for item in _plans(panel) if item.get("id") == plan_id), None)
            if not plan:
                await _send_menu(token, chat_id, "این طرح دیگر فعال نیست.")
                return
            result = await _adjust_service(panel, telegram_id, client_id, plan, action, message_id)
            if result.get("insufficient"):
                await _send(token, "sendMessage", {
                    "chat_id": chat_id,
                    "text": f"موجودی کافی نیست؛ موجودی: {_format_toman(result['balance'])}، قیمت: {_format_toman(result['price'])}.",
                    "reply_markup": {"inline_keyboard": [[{"text": "شارژ کیف پول", "callback_data": "open:wallet"}]]},
                })
            else:
                await _send_menu(token, chat_id, result.get("message") or result.get("error") or "عملیات انجام نشد.")
        return

    if data.startswith("buy:") and chat.get("type") == "private":
        try:
            _ensure_user(panel, user)
        except ValueError:
            return
        plan_id = data.split(":", 1)[1]
        plan = next((item for item in _plans(panel) if item.get("id") == plan_id), None)
        if not plan:
            await _send_menu(token, chat_id, "این طرح دیگر فعال نیست؛ فهرست طرح‌ها را دوباره باز کن.")
            return
        result = await _create_plan_client(panel, telegram_id, plan, message_id)
        if result.get("insufficient"):
            await _send(token, "sendMessage", {
                "chat_id": chat_id,
                "text": f"موجودی کافی نیست. موجودی: {_format_toman(result['balance'])}؛ قیمت طرح: {_format_toman(result['price'])}. ابتدا کیف پول را شارژ کن.",
                "reply_markup": {"inline_keyboard": [[{"text": "شارژ کیف پول", "callback_data": "open:wallet"}]]},
            })
        elif not result.get("ok"):
            await _send_menu(token, chat_id, result.get("error", "خرید انجام نشد."))
        elif result.get("client"):
            client = result["client"]
            base = _base_url(panel)
            sub_url = (base + "/s/" + client["sub_token"]) if base else ("/s/" + client["sub_token"])
            await _send_menu(token, chat_id, f"خرید موفق بود.\nسرویس: {client['name']}\nلینک اشتراک:\n{sub_url}\n\nاین لینک را خصوصی نگه دار.")
        return

    if data == "open:wallet":
        await _handle_message(panel, token, {"chat": chat, "from": user, "text": _menu_labels(panel)["wallet"]})
        return

    if data.startswith("dep:") and chat.get("type") == "private":
        try:
            amount = int(data.split(":", 1)[1])
        except ValueError:
            return
        if amount < 50000 or amount > 50000000:
            await _send_menu(token, chat_id, "مبلغ شارژ معتبر نیست.")
            return
        payment_id = _payment_create(panel, telegram_id, amount)
        payment_info = _setting(panel, "sales_bot_payment_info", "").strip()
        card_number = _setting(panel, "sales_bot_payment_card_number", "").strip()
        card_holder = _setting(panel, "sales_bot_payment_card_holder", "").strip()
        if card_number:
            payment_info = (payment_info + "\n\n" if payment_info else "") + "شماره کارت: " + card_number
        if card_holder:
            payment_info += "\nبه نام: " + card_holder
        if not payment_info:
            with panel.db() as conn:
                conn.execute("DELETE FROM sales_bot_payments WHERE id=?", (payment_id,))
            await _send_menu(token, chat_id, "اطلاعات پرداخت هنوز توسط مدیر تنظیم نشده است.")
            return
        await _send_menu(token, chat_id, f"مبلغ {_format_toman(amount)} را طبق اطلاعات زیر واریز کن:\n\n{payment_info}\n\nسپس تصویر رسید را همین‌جا ارسال کن. شناسه درخواست: {payment_id[:10]}")
        return

    if can_support and data.startswith("support:reply:"):
        target = data.rsplit(":", 1)[1]
        if target.isdigit():
            with panel.db() as conn:
                conn.execute(
                    "INSERT INTO sales_bot_admin_state(admin_id,action,target_id,created_at) VALUES(?,?,?,?) "
                    "ON CONFLICT(admin_id) DO UPDATE SET action=excluded.action,target_id=excluded.target_id,created_at=excluded.created_at",
                    (chat_id, "reply_user", target, _now()),
                )
            await _send_menu(token, chat_id, "پاسخ را در پیام بعدی بنویس. برای لغو /cancel")
        return

    if can_pay and data.startswith("pay:ok:"):
        payment_id = data.rsplit(":", 1)[1]
        ok, note = _approve_payment(panel, payment_id, chat_id)
        await _send_menu(token, chat_id, note)
        if ok:
            with panel.db() as conn:
                row = conn.execute("SELECT telegram_id,amount_toman FROM sales_bot_payments WHERE id=?", (payment_id,)).fetchone()
            if row:
                await _send(token, "sendMessage", {
                    "chat_id": row["telegram_id"],
                    "text": f"✅ رسید تأیید شد؛ {_format_toman(row['amount_toman'])} به کیف پولت اضافه شد.",
                    "reply_markup": _keyboard(),
                })
        return

    if can_pay and data.startswith("pay:no:"):
        payment_id = data.rsplit(":", 1)[1]
        with panel.db() as conn:
            row = conn.execute("SELECT status FROM sales_bot_payments WHERE id=?", (payment_id,)).fetchone()
            if not row or row["status"] != "awaiting_review":
                await _send_menu(token, chat_id, "این رسید قبلاً بررسی شده یا پیدا نشد.")
                return
            conn.execute(
                "INSERT INTO sales_bot_admin_state(admin_id,action,target_id,created_at) VALUES(?,'reject_payment',?,?) "
                "ON CONFLICT(admin_id) DO UPDATE SET action=excluded.action,target_id=excluded.target_id,created_at=excluded.created_at",
                (chat_id, payment_id, _now()),
            )
        await _send_menu(token, chat_id, "دلیل رد این رسید را در پیام بعدی بنویس. برای لغو بنویس /cancel")
        return


def install_sales_bot(app, panel):
    global _ACTIVE_PANEL
    _ACTIVE_PANEL = panel
    _init_tables(panel)

    def owner(request: Request) -> None:
        panel.require_role(request, "owner")
        panel.require_csrf(request)

    @app.get("/api/sales-bot/settings")
    async def sales_bot_settings(request: Request):
        panel.require_role(request, "owner")
        token = _setting(panel, "sales_bot_token")
        with panel.db() as conn:
            users = conn.execute("SELECT COUNT(*) n FROM sales_bot_users").fetchone()["n"]
            pending = conn.execute("SELECT COUNT(*) n FROM sales_bot_payments WHERE status='awaiting_review'").fetchone()["n"]
            payments = conn.execute("SELECT COALESCE(SUM(amount_toman),0) n FROM sales_bot_payments WHERE status='awaiting_review'").fetchone()["n"]
        return {
            "configured": bool(token),
            "token_masked": ("••••" + token[-4:]) if token else "",
            "admin_telegram_id": _setting(panel, "sales_bot_admin_id"),
            "admin_telegram_ids": _admin_ids(panel),
            "admin_roles": _setting(panel, "sales_bot_admin_roles", "{}"),
            "bot_display_name": _bot_display_name(panel),
            "bot_description": _setting(panel, "sales_bot_bot_description", DEFAULT_BOT_DESCRIPTION),
            "bot_short_description": _setting(panel, "sales_bot_bot_short_description", DEFAULT_BOT_SHORT_DESCRIPTION),
            "welcome_message": _setting(panel, "sales_bot_welcome_message", DEFAULT_WELCOME_MESSAGE),
            "menu_labels": _menu_labels(panel),
            "faq_text": _faq_text(panel),
            "payment_info": _setting(panel, "sales_bot_payment_info"),
            "payment_card_number": _setting(panel, "sales_bot_payment_card_number"),
            "payment_card_holder": _setting(panel, "sales_bot_payment_card_holder"),
            "plans": _plans(panel),
            "bot_username": _setting(panel, "sales_bot_username"),
            "users": int(users),
            "pending_payments": int(pending),
            "pending_amount_toman": int(payments),
        }

    @app.put("/api/sales-bot/settings")
    async def save_sales_bot_settings(request: Request):
        owner(request)
        body = await request.json()
        if not isinstance(body, dict) or set(body) - {"token", "admin_telegram_id", "admin_roles", "bot_display_name", "bot_description", "bot_short_description", "welcome_message", "menu_labels", "faq_text", "payment_info", "payment_card_number", "payment_card_holder", "plans"}:
            raise HTTPException(422, "Unsupported sales bot settings")
        token = str(body.get("token") or "").strip()
        current = _setting(panel, "sales_bot_token")
        if token and not re.fullmatch(r"[0-9]{5,12}:[A-Za-z0-9_-]{30,}", token):
            raise HTTPException(422, "Telegram Bot Token format is invalid")
        if not token and not current:
            raise HTTPException(422, "Enter the Telegram Bot Token first")
        admin_value = str(body.get("admin_telegram_id") or "").strip()
        try:
            admin_ids = _parse_admin_ids(admin_value) if admin_value else []
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        admin_id = ",".join(admin_ids)
        try:
            admin_roles = _parse_admin_roles(str(body.get("admin_roles") or ""), admin_ids)
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        if admin_ids and not admin_roles:
            if len(admin_ids) == 1:
                admin_roles = {admin_ids[0]: "owner"}
            else:
                raise HTTPException(422, "Assign a role to every Telegram admin")
        if admin_ids and set(admin_roles) != set(admin_ids):
            raise HTTPException(422, "Assign exactly one role to every Telegram admin")
        if admin_ids and "owner" not in admin_roles.values():
            raise HTTPException(422, "At least one Telegram admin must have the owner role")
        bot_display_name = str(body.get("bot_display_name", _bot_display_name(panel)) or DEFAULT_BOT_DISPLAY_NAME).strip() or DEFAULT_BOT_DISPLAY_NAME
        if not 2 <= len(bot_display_name) <= 64 or any(ord(ch) < 32 for ch in bot_display_name):
            raise HTTPException(422, "Telegram bot display name must be 2 to 64 printable characters")
        bot_description = str(body.get("bot_description") or DEFAULT_BOT_DESCRIPTION).strip() or DEFAULT_BOT_DESCRIPTION
        bot_short_description = str(body.get("bot_short_description") or DEFAULT_BOT_SHORT_DESCRIPTION).strip() or DEFAULT_BOT_SHORT_DESCRIPTION
        welcome_message = str(body.get("welcome_message") or DEFAULT_WELCOME_MESSAGE).strip() or DEFAULT_WELCOME_MESSAGE
        if len(bot_description) > 512:
            raise HTTPException(422, "Telegram bot description must be 512 characters or fewer")
        if len(bot_short_description) > 120:
            raise HTTPException(422, "Telegram bot short description must be 120 characters or fewer")
        if len(welcome_message) > 2000:
            raise HTTPException(422, "Telegram bot welcome message must be 2000 characters or fewer")
        current_menu_labels = _menu_labels(panel)
        supplied_menu_labels = body.get("menu_labels", current_menu_labels)
        if not isinstance(supplied_menu_labels, dict) or set(supplied_menu_labels) - set(DEFAULT_MENU_LABELS):
            raise HTTPException(422, "Customer menu labels have unsupported keys")
        menu_labels = {}
        for key, default in DEFAULT_MENU_LABELS.items():
            label = str(supplied_menu_labels.get(key) or default).strip()
            if not 2 <= len(label) <= 64 or any(ch in label for ch in "\r\n"):
                raise HTTPException(422, "Each customer menu label must be 2 to 64 characters on one line")
            menu_labels[key] = label
        if len(set(menu_labels.values())) != len(menu_labels):
            raise HTTPException(422, "Customer menu button labels must be unique")
        faq_text = str(body.get("faq_text", _faq_text(panel)) or "").strip() or DEFAULT_FAQ_TEXT
        if len(faq_text) > 4000:
            raise HTTPException(422, "FAQ text must be 4000 characters or fewer")
        payment_info = str(body.get("payment_info") or "").strip()
        if len(payment_info) > 2000:
            raise HTTPException(422, "Payment instructions are too long")
        card_number = re.sub(r"\D", "", _normalize_telegram_digits(body.get("payment_card_number") or ""))
        card_holder = str(body.get("payment_card_holder") or "").strip()
        if card_number and (len(card_number) != 16 or not _valid_card_number(card_number)):
            raise HTTPException(422, "Payment card number must be a valid 16-digit card number")
        if len(card_holder) > 80:
            raise HTTPException(422, "Card holder name is too long")
        plans = body.get("plans")
        if not isinstance(plans, list) or len(plans) > 20:
            raise HTTPException(422, "Plans must be a list containing at most 20 items")
        normalized = []
        seen = set()
        for item in plans:
            if not isinstance(item, dict):
                raise HTTPException(422, "Each plan must be an object")
            name = str(item.get("name") or "").strip()
            plan_id = str(item.get("id") or secrets.token_hex(4)).strip()
            volume = item.get("volume_gb")
            days = item.get("duration_days")
            price = item.get("price_toman")
            description = str(item.get("description") or "").strip()
            profiles = item.get("profiles") or []
            known_profiles = {profile["key"] for profile in panel.PROFILES}
            if not isinstance(profiles, list) or len(profiles) > len(known_profiles) or any(not isinstance(key, str) or key not in known_profiles for key in profiles) or len(set(profiles)) != len(profiles):
                raise HTTPException(422, "Plan profiles must be unique supported profile keys")
            if len(description) > 300:
                raise HTTPException(422, "Plan description is too long")
            if not name or len(name) > 48 or not re.fullmatch(r"[A-Za-z0-9_-]{4,16}", plan_id) or plan_id in seen:
                raise HTTPException(422, "Plan name or id is invalid")
            if any(not isinstance(x, int) or isinstance(x, bool) for x in (volume, days, price)):
                raise HTTPException(422, "Plan volume, duration and price must be whole numbers")
            if not 1 <= volume <= 1000 or not 1 <= days <= 3650 or not 1 <= price <= 100000000:
                raise HTTPException(422, "Plan volume, duration or price is outside the supported range")
            seen.add(plan_id)
            normalized.append({"id": plan_id, "name": name, "description": description, "profiles": profiles, "volume_gb": volume, "duration_days": days, "price_toman": price})
        if token and token != current:
            _set_setting(panel, "sales_bot_token", token)
            _set_setting(panel, "sales_bot_offset", "0")
            _set_setting(panel, "sales_bot_username", "")
        _set_setting(panel, "sales_bot_admin_id", admin_id)
        _set_setting(panel, "sales_bot_admin_roles", json.dumps(admin_roles, separators=(",", ":")))
        _set_setting(panel, "sales_bot_display_name", bot_display_name)
        _set_setting(panel, "sales_bot_bot_description", bot_description)
        _set_setting(panel, "sales_bot_bot_short_description", bot_short_description)
        _set_setting(panel, "sales_bot_welcome_message", welcome_message)
        _set_setting(panel, "sales_bot_menu_labels", json.dumps(menu_labels, ensure_ascii=False, separators=(",", ":")))
        _set_setting(panel, "sales_bot_faq_text", faq_text)
        _set_setting(panel, "sales_bot_payment_info", payment_info)
        _set_setting(panel, "sales_bot_payment_card_number", card_number)
        _set_setting(panel, "sales_bot_payment_card_holder", card_holder)
        _set_setting(panel, "sales_bot_plans", json.dumps(normalized, ensure_ascii=False, separators=(",", ":")))
        panel.event("INFO", "Telegram storefront settings updated.")
        return {"ok": True, "configured": bool(_setting(panel, "sales_bot_token")), "plan_count": len(normalized)}

    @app.post("/api/sales-bot/test")
    async def test_sales_bot(request: Request):
        owner(request)
        body = await request.json()
        token = str((body or {}).get("token") or _setting(panel, "sales_bot_token")).strip()
        if not re.fullmatch(r"[0-9]{5,12}:[A-Za-z0-9_-]{30,}", token):
            raise HTTPException(422, "Telegram Bot Token format is invalid")
        result = await asyncio.to_thread(_api, token, "getMe", {}, 12)
        if not result.get("ok"):
            raise HTTPException(502, "Telegram did not accept the Bot Token")
        bot = result.get("result") or {}
        return {"ok": True, "username": str(bot.get("username") or "")}

    @app.get("/api/sales-bot/payments")
    async def list_sales_bot_payments(request: Request):
        panel.require_role(request, "owner")
        with panel.db() as conn:
            rows = [dict(row) for row in conn.execute(
                "SELECT id,telegram_id,amount_toman,status,created_at FROM sales_bot_payments "
                "WHERE status IN ('awaiting_receipt','awaiting_review') ORDER BY created_at DESC LIMIT 50"
            )]
        return {"payments": rows}

    async def worker():
        offset = 0
        active_token = None
        active_profile_signature = None
        while True:
            token = _setting(panel, "sales_bot_token")
            if token != active_token:
                active_token = token
                try:
                    offset = max(0, int(_setting(panel, "sales_bot_offset", "0") or 0))
                except (TypeError, ValueError):
                    offset = 0
            admin_id = _setting(panel, "sales_bot_admin_id")
            profile_signature = (
                token,
                _bot_display_name(panel),
                _setting(panel, "sales_bot_bot_description", DEFAULT_BOT_DESCRIPTION),
                _setting(panel, "sales_bot_bot_short_description", DEFAULT_BOT_SHORT_DESCRIPTION),
            )
            if token and profile_signature != active_profile_signature:
                if await _sync_bot_profile(token, panel):
                    active_profile_signature = profile_signature
            if not token:
                await asyncio.sleep(5)
                continue
            try:
                if not _setting(panel, "sales_bot_username"):
                    meta = await asyncio.to_thread(_api, token, "getMe", {}, 12)
                    if meta.get("ok"):
                        username = str((meta.get("result") or {}).get("username") or "")
                        if username:
                            _set_setting(panel, "sales_bot_username", username)
                result = await asyncio.to_thread(_updates, token, offset, 20)
                if not result.get("ok"):
                    await asyncio.sleep(3)
                    continue
                for update in result.get("result") or []:
                    update_id = int(update.get("update_id", 0))
                    if isinstance(update.get("callback_query"), dict):
                        await _handle_callback(panel, token, update["callback_query"])
                    elif isinstance(update.get("message"), dict):
                        await _handle_message(panel, token, update["message"])
                    offset = max(offset, update_id + 1)
                    _set_setting(panel, "sales_bot_offset", str(offset))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                panel.event("WARNING", f"Telegram storefront poll failed: {str(exc)[:160]}")
                await asyncio.sleep(4)

    panel._globals["_sales_bot_worker"] = worker
    panel._globals["_sales_bot_init_tables"] = lambda: _init_tables(panel)
    return worker


__all__ = [
    "install_sales_bot",
    "_init_tables",
    "_ensure_user",
    "_approve_payment",
    "_reject_payment",
    "_create_plan_client",
    "_payment_create",
    "_plans",
]
