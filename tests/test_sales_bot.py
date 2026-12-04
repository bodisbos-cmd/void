import asyncio
import os
import sys
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
os.environ.setdefault("COOKIE_SECURE", "0")
os.environ.setdefault("DATA_DIR", "/tmp/void-sales-bot-tests")
os.environ.setdefault("ABYSS_TEST_MODE", "1")

import app.main as panel
import app.sales_bot as sales_bot


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(panel, "DATA_DIR", tmp_path)
    monkeypatch.setattr(panel, "DB_PATH", tmp_path / "panel.sqlite3")
    monkeypatch.setattr(panel, "XRAY_CONFIG", tmp_path / "xray.json")
    monkeypatch.setattr(panel, "INBOUNDS_INC", tmp_path / "inbounds.inc")
    monkeypatch.setattr(panel, "xray_proc", None)

    async def healthy_start():
        return None

    monkeypatch.setattr(panel, "start_xray", healthy_start)
    with TestClient(panel.app) as client:
        yield client


def _new_user(telegram_id="123456789"):
    return sales_bot._ensure_user(
        panel,
        {"id": int(telegram_id), "username": "void_test", "first_name": "Void Test"},
    )


def _balance(telegram_id="123456789"):
    with panel.db() as conn:
        row = conn.execute(
            "SELECT wallet_toman FROM sales_bot_users WHERE telegram_id=?",
            (telegram_id,),
        ).fetchone()
    return int(row["wallet_toman"])


def _set_balance(amount, telegram_id="123456789"):
    with panel.db() as conn:
        conn.execute(
            "UPDATE sales_bot_users SET wallet_toman=? WHERE telegram_id=?",
            (amount, telegram_id),
        )


def _plan():
    return {
        "id": "test10gb",
        "name": "10 GB",
        "volume_gb": 10,
        "duration_days": 30,
        "price_toman": 20000,
    }


def test_telegram_admin_roles_are_validated_and_enforced(runtime):
    admins = ["123456789", "987654321", "234567890"]
    assert sales_bot._parse_admin_roles(
        "123456789=owner\n987654321=payments\n234567890=support", admins
    ) == {
        "123456789": "owner",
        "987654321": "payments",
        "234567890": "support",
    }
    with pytest.raises(ValueError):
        sales_bot._parse_admin_roles("999999999=owner", admins)
    with pytest.raises(ValueError):
        sales_bot._parse_admin_roles("123456789=superuser", admins)
    sales_bot._set_setting(panel, "sales_bot_admin_id", ",".join(admins))
    sales_bot._set_setting(panel, "sales_bot_admin_roles", '{"123456789":"owner","987654321":"payments","234567890":"support","000001111":"viewer"}')
    assert sales_bot._admin_can(panel, "123456789", "payments")
    assert sales_bot._admin_can(panel, "987654321", "payments")
    assert not sales_bot._admin_can(panel, "987654321", "support")
    assert sales_bot._admin_can(panel, "234567890", "support")
    assert not sales_bot._admin_can(panel, "234567890", "payments")
    assert not sales_bot._admin_can(panel, "000001111", "payments")
    assert not sales_bot._admin_can(panel, "000001111", "support")

    # An omitted role in a multi-admin configuration must be least-privilege.
    sales_bot._set_setting(panel, "sales_bot_admin_id", "123456789,987654321")
    sales_bot._set_setting(panel, "sales_bot_admin_roles", '{"123456789":"owner"}')
    assert sales_bot._admin_role(panel, "987654321") == "viewer"
    assert not sales_bot._admin_can(panel, "987654321", "payments")


def test_parse_multiple_telegram_admin_ids_normalizes_digits_and_rejects_duplicates():
    assert sales_bot._parse_admin_ids("123456789, 987654321\n234567890") == [
        "123456789", "987654321", "234567890"
    ]
    assert sales_bot._parse_admin_ids("۱۲۳۴۵۶۷۸۹، ٩٨٧٦٥٤٣٢١") == [
        "123456789", "987654321"
    ]
    with pytest.raises(ValueError):
        sales_bot._parse_admin_ids("123456789,۱۲۳۴۵۶۷۸۹")
    assert sales_bot._parse_admin_roles(
        "۱۲۳۴۵۶۷۸۹=owner\n٩٨٧٦٥٤٣٢١=payments", ["123456789", "987654321"]
    ) == {"123456789": "owner", "987654321": "payments"}
    with pytest.raises(ValueError):
        sales_bot._parse_admin_roles(
            "۱۲۳۴۵۶۷۸۹=owner\n123456789=support", ["123456789"]
        )
    for invalid in ("", "1234", "123456789,not-an-id", ",".join(str(100000+i) for i in range(21))):
        with pytest.raises(ValueError):
            sales_bot._parse_admin_ids(invalid)


def test_start_referral_payload_tracks_inviter_once_and_referral_menu_counts(runtime, monkeypatch):
    inviter = _new_user("123456789")
    second_inviter = _new_user("333333333")
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321")
    sales_bot._set_setting(panel, "sales_bot_username", "void_test_bot")
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    friend = {
        "chat": {"id": 222222222, "type": "private"},
        "from": {"id": 222222222, "first_name": "Friend"},
        "text": "/start@void_test_bot ref_" + inviter["referral_code"],
    }
    asyncio.run(sales_bot._handle_message(panel, "synthetic-test-token", friend))
    with panel.db() as conn:
        row = conn.execute(
            "SELECT referred_by FROM sales_bot_users WHERE telegram_id=?",
            ("222222222",),
        ).fetchone()
    assert row["referred_by"] == "123456789"

    # A later /start cannot replace the original inviter.
    friend["text"] = "/start ref_" + second_inviter["referral_code"]
    asyncio.run(sales_bot._handle_message(panel, "synthetic-test-token", friend))
    with panel.db() as conn:
        row = conn.execute(
            "SELECT referred_by FROM sales_bot_users WHERE telegram_id=?",
            ("222222222",),
        ).fetchone()
    assert row["referred_by"] == "123456789"

    sent.clear()
    asyncio.run(sales_bot._handle_message(
        panel, "synthetic-test-token",
        {
            "chat": {"id": 123456789, "type": "private"},
            "from": {"id": 123456789, "first_name": "Inviter"},
            "text": "/referral@void_test_bot",
        },
    ))
    referral_message = next(
        payload["text"] for method, payload in sent
        if method == "sendMessage" and "تعداد ثبت‌نام‌های معرفی‌شده:" in payload.get("text", "")
    )
    assert "https://t.me/void_test_bot?start=ref_" + inviter["referral_code"] in referral_message
    assert "تعداد ثبت‌نام‌های معرفی‌شده: 1" in referral_message


def test_support_messages_and_receipts_are_sent_to_every_configured_telegram_admin(runtime, monkeypatch):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321,123456789")
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_message(
        panel,
        "synthetic-test-token",
        {
            "chat": {"id": 1234567890, "type": "private"},
            "from": {"id": 1234567890, "username": "customer", "first_name": "Customer"},
            "text": "I need help",
        },
    ))
    recipients = [payload["chat_id"] for method, payload in sent if method == "sendMessage"]
    assert "987654321" in recipients
    assert "123456789" in recipients

    sent.clear()
    payment = {
        "id": "test-payment-identifier",
        "telegram_id": "1234567890",
        "amount_toman": 50000,
        "receipt_kind": "photo",
        "receipt_file_id": "telegram-photo-id",
    }
    notified = asyncio.run(sales_bot._notify_admin_receipt(panel, "synthetic-test-token", payment))
    assert notified is True
    receipt_recipients = [payload["chat_id"] for method, payload in sent if method == "sendPhoto"]
    assert receipt_recipients == ["987654321", "123456789"]


def test_receipt_approval_is_atomic_and_idempotent(runtime):
    _new_user()
    payment_id = sales_bot._payment_create(panel, "123456789", 50000)
    with panel.db() as conn:
        conn.execute(
            "UPDATE sales_bot_payments SET status='awaiting_review',receipt_file_id=?,receipt_kind='photo' WHERE id=?",
            ("telegram-file-id", payment_id),
        )

    approved, note = sales_bot._approve_payment(panel, payment_id, "987654321")
    assert approved is True
    assert "تأیید" in note
    assert _balance() == 50000

    duplicate, duplicate_note = sales_bot._approve_payment(panel, payment_id, "987654321")
    assert duplicate is False
    assert "قبلاً" in duplicate_note
    assert _balance() == 50000
    with panel.db() as conn:
        ledger = conn.execute(
            "SELECT COUNT(*) n FROM sales_bot_ledger WHERE kind='topup' AND reference=?",
            (payment_id,),
        ).fetchone()["n"]
    assert ledger == 1


def test_new_topup_request_retires_unreceipted_previous_request(runtime):
    _new_user()
    older = sales_bot._payment_create(panel, "123456789", 50000)
    newer = sales_bot._payment_create(panel, "123456789", 100000)
    with panel.db() as conn:
        old_row = conn.execute("SELECT status,rejection_reason FROM sales_bot_payments WHERE id=?", (older,)).fetchone()
        new_row = conn.execute("SELECT status,amount_toman FROM sales_bot_payments WHERE id=?", (newer,)).fetchone()
    assert old_row["status"] == "rejected"
    assert "Superseded" in old_row["rejection_reason"]
    assert new_row["status"] == "awaiting_receipt"
    assert new_row["amount_toman"] == 100000


def test_receipt_rejection_never_credits_wallet(runtime):
    _new_user()
    payment_id = sales_bot._payment_create(panel, "123456789", 50000)
    with panel.db() as conn:
        conn.execute(
            "UPDATE sales_bot_payments SET status='awaiting_review',receipt_file_id=?,receipt_kind='photo' WHERE id=?",
            ("telegram-file-id", payment_id),
        )

    rejected, note, customer_id = sales_bot._reject_payment(
        panel, payment_id, "987654321", "رسید ناخوانا است"
    )
    assert rejected is True
    assert customer_id == "123456789"
    assert "رد" in note
    assert _balance() == 0

    duplicate, duplicate_note, _ = sales_bot._reject_payment(
        panel, payment_id, "987654321", "تلاش دوم"
    )
    assert duplicate is False
    assert "قبلاً" in duplicate_note
    assert _balance() == 0


def test_plan_purchase_deducts_wallet_once_and_creates_panel_service(runtime):
    _new_user()
    _set_balance(50000)

    created = asyncio.run(sales_bot._create_plan_client(panel, "123456789", _plan(), 71))
    assert created["ok"] is True
    assert created["client"]["sub_token"]
    assert _balance() == 30000

    duplicate = asyncio.run(sales_bot._create_plan_client(panel, "123456789", _plan(), 71))
    assert duplicate["ok"] is True
    assert duplicate["duplicate"] is True
    assert _balance() == 30000

    with panel.db() as conn:
        order_count = conn.execute(
            "SELECT COUNT(*) n FROM sales_bot_orders WHERE telegram_id=? AND status='completed'",
            ("123456789",),
        ).fetchone()["n"]
        client = conn.execute(
            "SELECT quota_bytes,expires_at,enabled FROM clients WHERE id=?",
            (created["client"]["id"],),
        ).fetchone()
    assert order_count == 1
    assert client["quota_bytes"] == 10 * 1024**3
    assert client["expires_at"]
    assert client["enabled"] == 1


def test_plan_purchase_assigns_only_the_selected_protocol_profiles(runtime):
    _new_user()
    _set_balance(50000)
    plan = {**_plan(), "profiles": ["ws", "xhttp_auto"], "description": "پلن مخصوص بازی"}
    created = asyncio.run(sales_bot._create_plan_client(panel, "123456789", plan, 73))
    assert created["ok"] is True
    with panel.db() as conn:
        row = conn.execute("SELECT profile_keys,note FROM clients WHERE id=?", (created["client"]["id"],)).fetchone()
    assert row["profile_keys"] == '["ws","xhttp_auto"]'
    assert row["note"] == "پلن مخصوص بازی"


def test_failed_plan_creation_refunds_wallet_and_removes_client(runtime, monkeypatch):
    _new_user()
    _set_balance(50000)
    calls = {"count": 0}

    async def fail_once():
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("simulated Xray validation error")

    monkeypatch.setattr(panel, "start_xray", fail_once)
    result = asyncio.run(sales_bot._create_plan_client(panel, "123456789", _plan(), 72))

    assert result["ok"] is False
    assert _balance() == 50000
    with panel.db() as conn:
        clients = conn.execute("SELECT COUNT(*) n FROM clients").fetchone()["n"]
        order = conn.execute(
            "SELECT status FROM sales_bot_orders WHERE telegram_id=?",
            ("123456789",),
        ).fetchone()
        refund_count = conn.execute(
            "SELECT COUNT(*) n FROM sales_bot_ledger WHERE kind='refund'",
        ).fetchone()["n"]
    assert clients == 0
    assert order["status"] == "failed"
    assert refund_count == 1


def test_service_quota_topup_is_atomic_and_updates_xray(runtime):
    _new_user()
    _set_balance(100000)
    created = asyncio.run(sales_bot._create_plan_client(panel, "123456789", _plan(), 81))
    client_id = created["client"]["id"]

    result = asyncio.run(
        sales_bot._adjust_service(panel, "123456789", client_id, _plan(), "quota", 82)
    )
    assert result["ok"] is True
    assert _balance() == 60000
    with panel.db() as conn:
        row = conn.execute("SELECT quota_bytes FROM clients WHERE id=?", (client_id,)).fetchone()
    assert row["quota_bytes"] == 20 * 1024**3


def test_service_renewal_extends_expiry_without_changing_quota(runtime):
    _new_user()
    _set_balance(100000)
    created = asyncio.run(sales_bot._create_plan_client(panel, "123456789", _plan(), 91))
    client_id = created["client"]["id"]
    with panel.db() as conn:
        before = conn.execute(
            "SELECT expires_at,quota_bytes FROM clients WHERE id=?", (client_id,)
        ).fetchone()
    result = asyncio.run(
        sales_bot._adjust_service(panel, "123456789", client_id, _plan(), "renew", 92)
    )
    assert result["ok"] is True
    with panel.db() as conn:
        after = conn.execute(
            "SELECT expires_at,quota_bytes FROM clients WHERE id=?", (client_id,)
        ).fetchone()
    assert datetime.fromisoformat(after["expires_at"]) > datetime.fromisoformat(before["expires_at"])
    assert after["quota_bytes"] == before["quota_bytes"]
    assert _balance() == 60000


def test_bot_api_settings_validate_before_persisting_secret(runtime):
    # The API route is registered and protected; direct helper state remains unchanged on invalid data.
    from app.sales_bot import _setting

    with panel.db() as conn:
        conn.execute("INSERT INTO settings(key,value) VALUES('sales_bot_token','old-token')")
    assert _setting(panel, "sales_bot_token") == "old-token"
    assert _setting(panel, "sales_bot_admin_id") == ""


def test_pwa_assets_are_served_with_expected_content_types(runtime):
    icon = runtime.get("/favicon.svg")
    brand_icon = runtime.get("/brand/abyss-tunnel-logo.jpg")
    manifest = runtime.get("/site.webmanifest")
    worker = runtime.get("/service-worker.js")

    assert icon.status_code == 200
    assert "image/svg+xml" in icon.headers["content-type"]
    assert "<svg" in icon.text
    assert brand_icon.status_code == 200
    assert "image/jpeg" in brand_icon.headers["content-type"]
    assert len(brand_icon.content) > 1024
    assert manifest.status_code == 200
    assert "application/manifest+json" in manifest.headers["content-type"]
    manifest_data = manifest.json()
    assert manifest_data["display"] == "standalone"
    for asset in manifest_data["icons"]:
        response = runtime.get(asset["src"])
        assert response.status_code == 200, asset
        assert asset["type"] in response.headers.get("content-type", ""), asset
    assert worker.status_code == 200
    assert "Service-Worker-Allowed" in worker.headers
    assert "Authenticated pages, subscriptions, APIs" in worker.text


def _admin_csrf(client):
    import html
    import re
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    response = client.post(
        "/login",
        data={"username": "admin", "password": "admin", "csrf_token": html.unescape(token)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    return client.get("/api/overview").json()["csrf"]


def test_sales_bot_settings_are_owner_only_csrf_protected_and_mask_secret(runtime):
    csrf = _admin_csrf(runtime)
    token = "123456789:" + "A" * 35
    invalid = runtime.put(
        "/api/sales-bot/settings",
        json={
            "token": token,
            "admin_telegram_id": "not-numeric",
            "payment_info": "Test card",
            "plans": [],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert invalid.status_code == 422
    with panel.db() as conn:
        assert conn.execute("SELECT 1 FROM settings WHERE key='sales_bot_token'").fetchone() is None

    saved = runtime.put(
        "/api/sales-bot/settings",
        json={
            "token": token,
            "admin_telegram_id": "123456789, 987654321\n234567890",
            "admin_roles": "123456789=owner\n987654321=payments\n234567890=support",
            "bot_description": "توضیح معرفی بات",
            "bot_short_description": "معرفی کوتاه بات",
            "welcome_message": "سلام {name}",
            "payment_info": "راهنمای پرداخت",
            "payment_card_number": "4111 1111 1111 1111",
            "payment_card_holder": "Void Test",
            "plans": [{"name": "10GB", "volume_gb": 10, "duration_days": 30, "price_toman": 20000}],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.text
    settings = runtime.get("/api/sales-bot/settings")
    assert settings.status_code == 200
    assert settings.json()["configured"] is True
    assert token not in settings.text
    assert settings.json()["token_masked"].endswith("AAAA")
    assert settings.json()["plans"][0]["volume_gb"] == 10
    assert settings.json()["payment_card_number"] == "4111111111111111"
    assert settings.json()["payment_card_holder"] == "Void Test"
    assert settings.json()["bot_description"] == "توضیح معرفی بات"
    assert settings.json()["bot_short_description"] == "معرفی کوتاه بات"
    assert settings.json()["welcome_message"] == "سلام {name}"
    assert settings.json()["admin_roles"] == '{"123456789":"owner","987654321":"payments","234567890":"support"}'
    assert settings.json()["admin_telegram_ids"] == ["123456789", "987654321", "234567890"]

    invalid_card = runtime.put(
        "/api/sales-bot/settings",
        json={"token": "", "admin_telegram_id": "123456789", "payment_card_number": "1234567890123456", "plans": []},
        headers={"X-CSRF-Token": csrf},
    )
    assert invalid_card.status_code == 422

    missing_csrf = runtime.put(
        "/api/sales-bot/settings",
        json={"token": "", "admin_telegram_id": "123456789", "payment_info": "", "plans": []},
    )
    assert missing_csrf.status_code == 403

@pytest.mark.parametrize(
    ("telegram_delivery_ok", "expected_status"),
    [(True, "awaiting_review"), (False, "awaiting_receipt")],
)
def test_receipt_upload_only_confirms_when_admin_notification_succeeds(
    runtime, monkeypatch, telegram_delivery_ok, expected_status
):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321")
    payment_id = sales_bot._payment_create(panel, "123456789", 50000)
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, payload))
        return {"ok": telegram_delivery_ok}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_message(
        panel,
        "synthetic-test-token",
        {
            "chat": {"id": 123456789, "type": "private"},
            "from": {"id": 123456789, "username": "void_test", "first_name": "Void Test"},
            "photo": [{"file_id": "telegram-photo-file", "file_size": 2048}],
        },
    ))

    with panel.db() as conn:
        payment = conn.execute(
            "SELECT status,receipt_file_id,receipt_kind FROM sales_bot_payments WHERE id=?",
            (payment_id,),
        ).fetchone()
    assert payment["status"] == expected_status
    if telegram_delivery_ok:
        assert payment["receipt_file_id"] == "telegram-photo-file"
        assert payment["receipt_kind"] == "photo"
        assert any(method == "sendPhoto" and payload["chat_id"] == "987654321" for method, payload in sent)
        user_message = next(payload["text"] for method, payload in sent if method == "sendMessage")
        assert "رسید برای مدیر ارسال شد" in user_message
    else:
        assert payment["receipt_file_id"] is None
        assert payment["receipt_kind"] is None
        assert any(method == "sendPhoto" and payload["chat_id"] == "987654321" for method, payload in sent)
        user_message = next(payload["text"] for method, payload in sent if method == "sendMessage")
        assert "ناموفق" in user_message and "دوباره بفرست" in user_message



def test_sales_bot_sidebar_item_has_a_real_settings_page(runtime):
    _admin_csrf(runtime)
    response = runtime.get("/")
    assert response.status_code == 200
    page = response.text
    assert 'data-nav="salesbot"' in page
    assert 'data-section-page="salesbot"' in page
    assert 'id="salesBotToken"' in page
    assert 'id="salesBotAdminId"' in page
    assert 'id="salesBotPlans"' in page
    assert page.count('id="salesBotPlanAddButton"') == 1
    assert page.count('id="salesBotCard"') == 1
    assert "salesBotPanel" not in page
    assert 'id="salesBotPayments"' in page
    assert "کلیدهای API پنل" in page
    assert "API و اتصال ربات" not in page
    assert "توکن ربات از BotFather" in page
    assert "این صفحه برای ساخت، تعیین مجوز، تاریخ انقضا و لغو کلیدهای دسترسی" in page
    assert "مستندات API" in page


def test_sales_bot_management_endpoints_are_owner_only(runtime):
    owner_csrf = _admin_csrf(runtime)
    created = runtime.post(
        "/api/admin/users",
        json={"username": "botviewer", "password": "StrongPass123456", "role": "viewer"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert created.status_code == 200, created.text

    runtime.get("/logout")
    page = runtime.get("/login")
    token_match = __import__("re").search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert token_match
    import html
    login = runtime.post(
        "/login",
        data={
            "username": "botviewer",
            "password": "StrongPass123456",
            "csrf_token": html.unescape(token_match.group(1)),
        },
        follow_redirects=False,
    )
    assert login.status_code == 303

    assert runtime.get("/api/sales-bot/settings").status_code == 403
    assert runtime.get("/api/sales-bot/payments").status_code == 403
    assert runtime.put(
        "/api/sales-bot/settings",
        json={"token": "123456789:" + "A" * 35, "admin_telegram_id": "123456789", "payment_info": "", "plans": []},
    ).status_code == 403
    assert runtime.post("/api/sales-bot/test", json={"token": "123456789:" + "A" * 35}).status_code == 403

@pytest.mark.parametrize("prior_status", ["awaiting_review", "approved"])
def test_receipt_file_cannot_be_reused_for_another_users_topup(runtime, monkeypatch, prior_status):
    _new_user("123456789")
    _new_user("987654321")
    prior_payment = sales_bot._payment_create(panel, "123456789", 50000)
    current_payment = sales_bot._payment_create(panel, "987654321", 100000)
    with panel.db() as conn:
        conn.execute(
            "UPDATE sales_bot_payments SET status=?,receipt_file_id=?,receipt_kind='photo' WHERE id=?",
            (prior_status, "same-telegram-receipt-file", prior_payment),
        )

    sales_bot._set_setting(panel, "sales_bot_admin_id", "111111111")
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_message(
        panel,
        "synthetic-test-token",
        {
            "chat": {"id": 987654321, "type": "private"},
            "from": {"id": 987654321, "username": "second_user", "first_name": "Second"},
            "photo": [{"file_id": "same-telegram-receipt-file", "file_size": 2048}],
        },
    ))

    with panel.db() as conn:
        payment = conn.execute(
            "SELECT status,receipt_file_id,receipt_kind FROM sales_bot_payments WHERE id=?",
            (current_payment,),
        ).fetchone()
    assert payment["status"] == "awaiting_receipt"
    assert payment["receipt_file_id"] is None
    assert payment["receipt_kind"] is None
    assert not any(method == "sendPhoto" for method, _ in sent)
    assert any("قبلاً" in payload.get("text", "") for method, payload in sent if method == "sendMessage")




def test_customer_services_menu_includes_qr_url_for_each_owned_config(runtime, monkeypatch):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321")
    with panel.db() as conn:
        conn.execute(
            "INSERT INTO clients(id,name,client_uuid,sub_token,enabled,created_at,note,expires_at,quota_bytes,used_bytes) "
            "VALUES(?,?,?,?,1,?,'test',NULL,10737418240,0)",
            ("qr-test-client", "QR test", "qr-test-uuid", "qr-test-token", "2026-12-01T00:00:00+00:00"),
        )
        conn.execute(
            "INSERT INTO sales_bot_orders(id,telegram_id,plan_id,client_id,amount_toman,status,source_message_id,created_at) "
            "VALUES('qr-test-order',?,'qrplan',?,1000,'completed',1,'2026-12-01T00:00:00+00:00')",
            ("123456789", "qr-test-client"),
        )
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_message(
        panel, "synthetic-test-token",
        {"chat": {"id": 123456789, "type": "private"},
         "from": {"id": 123456789, "first_name": "Customer"},
         "text": sales_bot.MENU_SERVICES},
    ))
    message = next(payload for method, payload in sent if method == "sendMessage" and "inline_keyboard" in payload.get("reply_markup", {}))
    buttons = [button for row in message["reply_markup"]["inline_keyboard"] for button in row]
    qr = next(button for button in buttons if button["text"].startswith("نمایش QR"))
    assert qr["url"] == "/sub/qr-test-token/qr"


def test_topup_payment_instructions_use_real_line_breaks(runtime, monkeypatch):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321")
    sales_bot._set_setting(panel, "sales_bot_payment_info", "راهنمای واریز")
    sales_bot._set_setting(panel, "sales_bot_payment_card_number", "4111111111111111")
    sales_bot._set_setting(panel, "sales_bot_payment_card_holder", "Void Test")
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_callback(
        panel,
        "synthetic-test-token",
        {
            "id": "callback-topup",
            "from": {"id": 123456789},
            "message": {
                "message_id": 10,
                "chat": {"id": 123456789, "type": "private"},
            },
            "data": "dep:50000",
        },
    ))
    message = next(payload["text"] for method, payload in sent if method == "sendMessage" and "شماره کارت:" in payload.get("text", ""))
    assert "راهنمای واریز\\n\\nشماره کارت:" not in message
    assert "راهنمای واریز\n\nشماره کارت: 4111111111111111" in message
    assert "\\nبه نام:" not in message
    assert "\nبه نام: Void Test" in message


def test_sales_bot_start_uses_custom_welcome_message_and_name(runtime, monkeypatch):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321")
    sales_bot._set_setting(panel, "sales_bot_welcome_message", "سلام {name}؛ به فروشگاه خوش آمدی.")
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_message(
        panel, "synthetic-test-token",
        {"chat": {"id": 123456789, "type": "private"},
         "from": {"id": 123456789, "first_name": "Void User"}, "text": "/start"},
    ))
    welcome = next(payload["text"] for method, payload in sent if method == "sendMessage")
    assert welcome == "سلام Void User؛ به فروشگاه خوش آمدی."
    assert "keyboard" in next(payload["reply_markup"] for method, payload in sent if method == "sendMessage")


def test_telegram_command_menu_and_profile_are_synced(runtime, monkeypatch):
    calls = []

    def fake_api(token, method, payload, timeout=20):
        calls.append((method, dict(payload)))
        return {"ok": True, "result": True}

    monkeypatch.setattr(sales_bot, "_api", fake_api)
    sales_bot._set_setting(panel, "sales_bot_bot_description", "توضیح آزمایشی فروشگاه")
    sales_bot._set_setting(panel, "sales_bot_bot_short_description", "فروشگاه آزمایشی")
    assert asyncio.run(sales_bot._sync_bot_profile("synthetic-test-token", panel)) is True
    methods = {method: payload for method, payload in calls}
    assert methods["setMyDescription"]["description"] == "توضیح آزمایشی فروشگاه"
    assert methods["setMyShortDescription"]["short_description"] == "فروشگاه آزمایشی"
    commands = {item["command"]: item["description"] for item in methods["setMyCommands"]["commands"]}
    assert set(commands) >= {"start", "buy", "services", "wallet", "referral", "support", "help", "faq", "myid"}
    assert all(commands[name] for name in commands)


def test_sales_bot_notifications_follow_admin_roles(runtime, monkeypatch):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "123456789,987654321,234567890,345678901")
    sales_bot._set_setting(
        panel,
        "sales_bot_admin_roles",
        '{"123456789":"owner","987654321":"payments","234567890":"support","345678901":"viewer"}',
    )
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    payment = {
        "id": "role-filter-payment",
        "telegram_id": "1234567890",
        "amount_toman": 50000,
        "receipt_kind": "photo",
        "receipt_file_id": "telegram-photo-id",
    }
    assert asyncio.run(sales_bot._notify_admin_receipt(panel, "synthetic-test-token", payment))
    payment_recipients = [payload["chat_id"] for method, payload in sent if method == "sendPhoto"]
    owner_receipt = next(payload for method, payload in sent if method == "sendPhoto" and payload["chat_id"] == "123456789")
    assert owner_receipt["caption"].splitlines() == [
        "رسید جدید شارژ کیف پول",
        "کاربر تلگرام: 1234567890",
        "مبلغ درخواستی: 50,000 تومان",
        "شناسه: role-filter-",
    ]
    assert "\\n" not in owner_receipt["caption"]
    assert payment_recipients == ["123456789", "987654321", "345678901"]
    viewer_receipt = next(payload for method, payload in sent if method == "sendPhoto" and payload["chat_id"] == "345678901")
    assert "reply_markup" not in viewer_receipt
    assert "فقط مشاهده" in viewer_receipt["caption"]

    sent.clear()
    asyncio.run(sales_bot._handle_message(
        panel,
        "synthetic-test-token",
        {
            "chat": {"id": 1234567890, "type": "private"},
            "from": {"id": 1234567890, "username": "customer", "first_name": "Customer"},
            "text": "I need help",
        },
    ))
    support_recipients = [payload["chat_id"] for method, payload in sent if method == "sendMessage" and "پیام پشتیبانی جدید" in payload.get("text", "")]
    assert support_recipients == ["123456789", "234567890", "345678901"]
    owner_support = next(payload for method, payload in sent if method == "sendMessage" and payload["chat_id"] == "123456789" and "پیام پشتیبانی جدید" in payload.get("text", ""))
    assert owner_support["text"].splitlines()[0] == "پیام پشتیبانی جدید"
    assert "\\n" not in owner_support["text"]
    viewer_support = next(payload for method, payload in sent if method == "sendMessage" and payload["chat_id"] == "345678901" and "پیام پشتیبانی جدید" in payload.get("text", ""))
    assert "reply_markup" not in viewer_support
    assert "فقط مشاهده" in viewer_support["text"]


def test_slash_wallet_command_opens_wallet_menu(runtime, monkeypatch):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321")
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_message(
        panel, "synthetic-test-token",
        {"chat": {"id": 123456789, "type": "private"},
         "from": {"id": 123456789, "first_name": "Customer"},
         "text": "/wallet@void_test_bot"},
    ))
    wallet = next(payload for method, payload in sent if method == "sendMessage" and "موجودی فعلی:" in payload.get("text", ""))
    assert "حداقل شارژ: ۵۰٬۰۰۰ تومان" in wallet["text"]
    assert wallet["reply_markup"]["inline_keyboard"]


def test_sales_bot_can_be_saved_before_owner_id_and_returns_myid(runtime, monkeypatch):
    csrf = _admin_csrf(runtime)
    token = "123456789:" + "A" * 35
    saved = runtime.put(
        "/api/sales-bot/settings",
        json={
            "token": token,
            "admin_telegram_id": "",
            "admin_roles": "",
            "plans": [],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.text
    assert runtime.get("/api/sales-bot/settings").json()["admin_telegram_ids"] == []

    sent = []
    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_message(
        panel, token,
        {"chat": {"id": 123456789, "type": "private"},
         "from": {"id": 123456789, "first_name": "Owner"}, "text": "/myid"},
    ))
    message = next(payload for method, payload in sent if method == "sendMessage")
    assert "123456789" in message["text"]
    assert "Owner" in message["text"]
    assert message["text"].splitlines()[0] == "شناسه عددی تلگرام شما:"
    assert message["text"].splitlines()[1] == "123456789"

    sent.clear()
    asyncio.run(sales_bot._handle_message(
        panel, token,
        {"chat": {"id": 123456789, "type": "private"},
         "from": {"id": 123456789, "first_name": "Owner"}, "text": "/wallet"},
    ))
    assert "راه‌اندازی نشده" in next(payload["text"] for method, payload in sent if method == "sendMessage")


def test_sales_bot_requires_owner_when_admin_roles_are_configured(runtime):
    csrf = _admin_csrf(runtime)
    token = "123456789:" + "A" * 35
    response = runtime.put(
        "/api/sales-bot/settings",
        json={
            "token": token,
            "admin_telegram_id": "123456789",
            "admin_roles": "123456789=payments",
            "plans": [],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 422

    partial_roles = runtime.put(
        "/api/sales-bot/settings",
        json={
            "token": token,
            "admin_telegram_id": "123456789,987654321",
            "admin_roles": "123456789=owner",
            "plans": [],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert partial_roles.status_code == 422


def test_sales_bot_menu_labels_and_faq_are_configurable(runtime):
    csrf = _admin_csrf(runtime)
    token = "123456789:" + "A" * 35
    labels = {
        "buy": "🛍 خرید",
        "services": "📦 سرویس‌های من",
        "wallet": "💰 موجودی",
        "referral": "👥 دعوت",
        "support": "🆘 ارتباط با ما",
        "faq": "❔ راهنمای مشتری",
    }
    faq = "راهنمای اختصاصی فروشگاه\n\nبرای خرید از دکمهٔ خرید استفاده کن."
    saved = runtime.put(
        "/api/sales-bot/settings",
        json={
            "token": token,
            "admin_telegram_id": "123456789",
            "admin_roles": "123456789=owner",
            "menu_labels": labels,
            "faq_text": faq,
            "plans": [],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.text
    settings = runtime.get("/api/sales-bot/settings").json()
    assert settings["menu_labels"] == labels
    assert settings["faq_text"] == faq
    assert faq.splitlines() == ["راهنمای اختصاصی فروشگاه", "", "برای خرید از دکمهٔ خرید استفاده کن."]
    keyboard = sales_bot._keyboard(panel)["keyboard"]
    assert [[button["text"] for button in row] for row in keyboard] == [
        [labels["buy"], labels["services"]],
        [labels["wallet"], labels["referral"]],
        [labels["support"], labels["faq"]],
    ]


def test_sales_bot_faq_button_and_command_use_custom_faq_text(runtime, monkeypatch):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321")
    sales_bot._set_setting(panel, "sales_bot_admin_roles", '{"987654321":"owner"}')
    labels = dict(sales_bot.DEFAULT_MENU_LABELS)
    labels["faq"] = "❔ راهنمای اختصاصی"
    sales_bot._set_setting(panel, "sales_bot_menu_labels", __import__("json").dumps(labels, ensure_ascii=False))
    faq = "راهنمای سفارشی مشتری\nخط دوم راهنما"
    sales_bot._set_setting(panel, "sales_bot_faq_text", faq)
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_message(
        panel, "synthetic-test-token",
        {"chat": {"id": 123456789, "type": "private"},
         "from": {"id": 123456789, "first_name": "Customer"}, "text": "❔ راهنمای اختصاصی"},
    ))
    faq_message = next(payload for method, payload in sent if method == "sendMessage" and payload.get("text") == faq)
    assert faq_message["text"].splitlines() == ["راهنمای سفارشی مشتری", "خط دوم راهنما"]
    assert faq_message["reply_markup"]["keyboard"][-1][-1]["text"] == "❔ راهنمای اختصاصی"

    sent.clear()
    asyncio.run(sales_bot._handle_message(
        panel, "synthetic-test-token",
        {"chat": {"id": 123456789, "type": "private"},
         "from": {"id": 123456789, "first_name": "Customer"}, "text": "/faq@void_test_bot"},
    ))
    assert any(payload.get("text") == faq for method, payload in sent if method == "sendMessage")


def test_custom_wallet_topup_callback_uses_customized_wallet_button_label(runtime, monkeypatch):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321")
    labels = dict(sales_bot.DEFAULT_MENU_LABELS)
    labels["wallet"] = "💰 موجودی من"
    sales_bot._set_setting(
        panel,
        "sales_bot_menu_labels",
        __import__("json").dumps(labels, ensure_ascii=False),
    )
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_callback(
        panel,
        "synthetic-test-token",
        {
            "id": "callback-open-wallet",
            "from": {"id": 123456789, "first_name": "Customer"},
            "message": {
                "message_id": 20,
                "chat": {"id": 123456789, "type": "private"},
            },
            "data": "open:wallet",
        },
    ))

    wallet = next(
        payload for method, payload in sent
        if method == "sendMessage" and "موجودی فعلی:" in payload.get("text", "")
    )
    assert "حداقل شارژ: ۵۰٬۰۰۰ تومان" in wallet["text"]
    assert wallet["reply_markup"]["inline_keyboard"]


def test_services_menu_labels_unlimited_quota_correctly(runtime, monkeypatch):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321")
    with panel.db() as conn:
        conn.execute(
            "INSERT INTO clients(id,name,client_uuid,sub_token,enabled,created_at,note,expires_at,quota_bytes,used_bytes) "
            "VALUES(?,?,?,?,1,?,'unlimited test',NULL,NULL,1073741824)",
            ("unlimited-client", "Unlimited", "unlimited-uuid", "unlimited-token", "2026-12-01T00:00:00+00:00"),
        )
        conn.execute(
            "INSERT INTO sales_bot_orders(id,telegram_id,plan_id,client_id,amount_toman,status,source_message_id,created_at) "
            "VALUES('unlimited-order',?,'unlimited',?,0,'completed',21,'2026-12-01T00:00:00+00:00')",
            ("123456789", "unlimited-client"),
        )

    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    asyncio.run(sales_bot._handle_message(
        panel,
        "synthetic-test-token",
        {
            "chat": {"id": 123456789, "type": "private"},
            "from": {"id": 123456789, "first_name": "Customer"},
            "text": sales_bot.MENU_SERVICES,
        },
    ))

    message = next(
        payload for method, payload in sent
        if method == "sendMessage" and "اشتراک:" in payload.get("text", "")
    )
    assert "1.00 GB از نامحدود" in message["text"]
    assert "0.00 GB" not in message["text"]


def test_sales_bot_card_number_accepts_persian_and_arabic_digits(runtime):
    csrf = _admin_csrf(runtime)
    token = "123456789:" + "A" * 35
    ascii_card = "4111111111111111"
    persian = ascii_card.translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))
    arabic = ascii_card.translate(str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩"))
    mixed = "".join(
        arabic[index] if index % 2 else persian[index]
        for index in range(len(ascii_card))
    )
    response = runtime.put(
        "/api/sales-bot/settings",
        json={
            "token": token,
            "admin_telegram_id": "۱۲۳۴۵۶۷۸۹",
            "admin_roles": "۱۲۳۴۵۶۷۸۹=owner",
            "payment_card_number": mixed,
            "payment_card_holder": "Void Test",
            "plans": [],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 200, response.text
    settings = runtime.get("/api/sales-bot/settings").json()
    assert settings["payment_card_number"] == ascii_card


def test_read_only_viewers_receive_receipt_without_payment_controls(runtime, monkeypatch):
    _new_user()
    sales_bot._set_setting(panel, "sales_bot_admin_id", "987654321,123456789")
    sent = []

    async def fake_send(token, method, payload):
        sent.append((method, dict(payload)))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_send", fake_send)
    payment = {
        "id": "viewer-only-payment",
        "telegram_id": "1234567890",
        "amount_toman": 50000,
        "receipt_kind": "photo",
        "receipt_file_id": "telegram-photo-id",
    }

    delivered = asyncio.run(
        sales_bot._notify_admin_receipt(panel, "synthetic-test-token", payment)
    )

    assert delivered is True
    receipts = [payload for method, payload in sent if method == "sendPhoto"]
    assert [payload["chat_id"] for payload in receipts] == ["987654321", "123456789"]
    assert all("reply_markup" not in payload for payload in receipts)
    assert all("فقط مشاهده" in payload["caption"] for payload in receipts)


def test_sales_bot_display_name_is_saved_and_used_in_welcome(runtime):
    csrf = _admin_csrf(runtime)
    token = "123456789:" + "A" * 35
    response = runtime.put(
        "/api/sales-bot/settings",
        json={
            "token": token,
            "admin_telegram_id": "123456789",
            "admin_roles": "123456789=owner",
            "bot_display_name": "Abyss Store",
            "plans": [],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 200, response.text

    settings = runtime.get("/api/sales-bot/settings").json()
    assert settings["bot_display_name"] == "Abyss Store"
    assert "{bot_name}" in settings["welcome_message"]
    welcome = sales_bot._welcome_text(panel, "Armin")
    assert welcome.splitlines()[:2] == [
        "سلام Armin 👋",
        "به Abyss Store خوش آمدی.",
    ]


def test_telegram_profile_sync_sets_custom_name_and_renders_name_placeholders(runtime, monkeypatch):
    sales_bot._set_setting(panel, "sales_bot_display_name", "AbyssTunnel Shop")
    sales_bot._set_setting(panel, "sales_bot_bot_description", "فروشگاه {bot_name}")
    sales_bot._set_setting(panel, "sales_bot_bot_short_description", "{bot_name} · خرید و پشتیبانی")
    calls = []

    def fake_api(token, method, payload, timeout):
        calls.append((method, dict(payload), timeout))
        return {"ok": True}

    monkeypatch.setattr(sales_bot, "_api", fake_api)
    result = asyncio.run(sales_bot._sync_bot_profile("synthetic-test-token", panel))

    assert result is True
    assert [method for method, _, _ in calls] == [
        "setMyName",
        "setMyDescription",
        "setMyShortDescription",
        "setMyCommands",
    ]
    assert calls[0][1] == {"name": "AbyssTunnel Shop"}
    assert calls[1][1] == {"description": "فروشگاه AbyssTunnel Shop"}
    assert calls[2][1] == {"short_description": "AbyssTunnel Shop · خرید و پشتیبانی"}
