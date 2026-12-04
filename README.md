<div align="center">

<img src="docs/assets/void-header.svg" alt="Void" width="100%">

# Void

**پنل فارسی مدیریت سرویس‌های Xray با لینک اشتراک، مانیتورینگ و فروشگاه تلگرام**

[امکانات](#امکانات) · [تصاویر](#تصاویر-پنل) · [نصب](#نصب) · [مستندات](#مستندات) · [تست‌ها](#وضعیت-پروژه)

[![Tests](https://github.com/bodisbos-cmd/void/actions/workflows/tests.yml/badge.svg)](https://github.com/bodisbos-cmd/void/actions/workflows/tests.yml)
[![Security](https://github.com/bodisbos-cmd/void/actions/workflows/security.yml/badge.svg)](https://github.com/bodisbos-cmd/void/actions/workflows/security.yml)
[![Visual Preview](https://github.com/bodisbos-cmd/void/actions/workflows/visual-preview.yml/badge.svg)](https://github.com/bodisbos-cmd/void/actions/workflows/visual-preview.yml)

</div>

## معرفی

**Void** یک پنل مستقل و فارسی برای مدیریت سرویس‌های مبتنی بر **Xray-core** است. پنل با رابط راست‌چین طراحی شده و امکانات مدیریت کاربران، اشتراک‌ها، مصرف سرویس و فروش از طریق بات تلگرام را در یک محیط جمع کرده است.

## تصاویر پنل

تصاویر از اجرای واقعی پنل در مرورگر Chromium و با اطلاعات آزمایشی ساخته شده‌اند.

<img src="docs/assets/void-showcase.gif" alt="نمایی از بخش‌های مختلف پنل Void" width="100%">

| داشبورد | نسخه موبایل |
|---|---|
| <img src="docs/assets/dashboard-desktop.jpg" alt="داشبورد Void" width="100%"> | <img src="docs/assets/dashboard-mobile.jpg" alt="Void در موبایل" width="100%"> |

| مدیریت کاربران | بات فروش تلگرام |
|---|---|
| <img src="docs/assets/users-desktop.jpg" alt="مدیریت کاربران" width="100%"> | <img src="docs/assets/sales-bot-desktop.jpg" alt="تنظیمات بات فروش" width="100%"> |

| ساخت سرویس | پروفایل‌های اتصال |
|---|---|
| <img src="docs/assets/create-service-desktop.jpg" alt="ساخت سرویس" width="100%"> | <img src="docs/assets/profiles-desktop.jpg" alt="پروفایل‌های اتصال" width="100%"> |

| منوی موبایل | بات فروش در موبایل |
|---|---|
| <img src="docs/assets/menu-compact-320.jpg" alt="منوی موبایل" width="100%"> | <img src="docs/assets/sales-bot-mobile.jpg" alt="بات فروش در موبایل" width="100%"> |

## امکانات

- مدیریت کاربران، سهمیه و تاریخ انقضا
- لینک اشتراک اختصاصی و QR Code
- پروفایل‌های اتصال مبتنی بر Xray
- داشبورد، نمودار مصرف و پایش منابع
- نقش‌های مدیریتی و کلیدهای API
- بکاپ و بازیابی اطلاعات
- رابط واکنش‌گرا و نصب به‌شکل PWA
- بات فروش داخلی تلگرام با طرح‌های فروش، کیف پول و تأیید دستی رسید پرداخت

## نصب

**Railway:** برای نصب روی Railway، ساخت Volume و تنظیم دامنه، [راهنمای نصب](docs/DEPLOY_FA.md) را دنبال کن.

**Docker:** برای اجرای محلی یا نصب روی سرور شخصی، [راهنمای Docker Compose](docs/DEPLOY_DOCKER_FA.md) را ببین.

اجرای سریع محلی:

~~~bash
docker build -t void .
docker run --rm -p 8080:8080 -e COOKIE_SECURE=0 -v "$PWD/data:/data" void
~~~

سپس آدرس http://localhost:8080 را باز کن. مقدار COOKIE_SECURE=0 فقط برای تست محلی با HTTP است.

## مستندات

| راهنما | توضیح |
|---|---|
| [اتصال کاربران](docs/CONNECT_FA.md) | واردکردن لینک اشتراک در برنامه‌های کلاینت |
| [نصب و استقرار](docs/DEPLOY_FA.md) | راه‌اندازی روی Railway |
| [بات فروش تلگرام](docs/SALES_BOT_FA.md) | ساخت بات، تنظیم طرح‌ها و مدیریت پرداخت |
| [API](docs/API_FA.md) | استفاده از API برای ابزارهای خارجی |
| [معماری پروژه](docs/ARCHITECTURE_FA.md) | آشنایی با اجزای برنامه و ساختار فایل‌ها |
| [عملکرد و سرعت](docs/PERFORMANCE_FA.md) | توضیح مانیتورینگ و محدودیت سنجش تأخیر |
| [امکانات](docs/FEATURE_MATRIX_FA.md) | فهرست قابلیت‌ها و موارد پشتیبانی‌نشده |
| [نقشه راه](docs/ROADMAP_FA.md) | وضعیت فعلی و بهبودهای بعدی |

## وضعیت پروژه

تست‌های خودکار شامل تست برنامه، ساخت و اجرای کانتینر، بررسی مسیرهای Xray، اسکن امنیتی و بررسی تصویری رابط هستند.

موفقیت CI به‌تنهایی به معنی آزمایش روی Railway یا تأیید اتصال از همهٔ اپراتورها و دستگاه‌ها نیست. راه‌اندازی BotFather، تنظیم SUPPORT_URL و آزمون نهایی روی سرور و شبکهٔ واقعی باید جداگانه انجام شود.

**محدودیت‌های فعلی:** این نسخه چندنودی نیست، WireGuard/UDP عمومی ارائه نمی‌کند و شمارش لحظه‌ای اتصال‌ها یا تعیین سقف تعداد کاربر برای هر کانفیگ را ندارد. عدد تأخیر صفحهٔ اشتراک نیز پینگ واقعی تونل از دستگاه کاربر نیست.

---

<div align="center">

ساخته‌شده برای مدیریت ساده‌تر سرویس‌های Xray

</div>
