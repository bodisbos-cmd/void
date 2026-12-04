# راهنمای REST API در Void

<div dir="rtl" align="right">

این API برای اتصال **برنامه‌ها و ابزارهای خارجی** به پنل است. برای بات فروش داخلی تلگرام از توکن BotFather در بخش بات فروش استفاده کن؛ بات داخلی به کلید REST API نیاز ندارد.

اگر فقط از رابط وب Void استفاده می‌کنی، نیازی به ساخت API Key نداری.

</div>

## ۱ — ساخت کلید API
1. با حساب Owner وارد پنل شو.
2. بخش **مدیریت کلیدهای API** را باز کن.
3. یک کلید تازه بساز.
4. فقط مجوزهایی را فعال کن که برنامه واقعاً نیاز دارد.
5. تاریخ انقضا را مشخص کن و کلید را در محل امن ذخیره کن.

**کلید کامل فقط یک بار نمایش داده می‌شود.** آن را در کد عمومی، GitHub، پیام‌رسان یا گزارش خطا قرار نده. در صورت افشا، کلید را لغو و کلید تازه‌ای با مجوزهای محدود بساز.

## ۲ — احراز هویت
تمام درخواست‌ها باید هدر زیر را داشته باشند. مقدار نمونه را با کلید واقعی خودت جایگزین کن:

~~~http
Authorization: Bearer YOUR_API_TOKEN
~~~

آدرس پایه، دامنهٔ HTTPS پنل خودت است:

~~~text
https://YOUR-DASHBOARD-DOMAIN
~~~

## ۳ — مجوزها
| مجوز | کاربرد |
|---|---|
| <code dir="ltr">clients:read</code> | خواندن فهرست و اطلاعات کاربران |
| <code dir="ltr">clients:write</code> | ساخت، ویرایش، ریست مصرف یا حذف سرویس |
| <code dir="ltr">subscriptions:read</code> | دریافت لینک و اطلاعات اشتراک |
| <code dir="ltr">metrics:read</code> | خواندن شاخص‌های سیستم و گزارش مصرف |

برای ابزار گزارش‌گیری، معمولاً دسترسی خواندن کافی است. فقط مجوزهای نوشتن موردنیاز را به ابزاری بده که واقعاً سرویس می‌سازد یا تغییر می‌دهد.

## ۴ — مسیرهای API
| Method | Path | Permission | کاربرد |
|---|---|---|---|
| <code dir="ltr">GET</code> | <code dir="ltr">/api/v1/health</code> | <code dir="ltr">clients:read</code> | بررسی دسترسی API |
| <code dir="ltr">GET</code> | <code dir="ltr">/api/v1/system/metrics</code> | <code dir="ltr">metrics:read</code> | آمار منابع و مصرف ثبت‌شده |
| <code dir="ltr">GET</code> | <code dir="ltr">/api/v1/clients</code> | <code dir="ltr">clients:read</code> | فهرست کاربران |
| <code dir="ltr">POST</code> | <code dir="ltr">/api/v1/clients</code> | <code dir="ltr">clients:write</code> | ساخت سرویس |
| <code dir="ltr">PATCH</code> | <code dir="ltr">/api/v1/clients/{id}</code> | <code dir="ltr">clients:write</code> | ویرایش اطلاعات سرویس |
| <code dir="ltr">POST</code> | <code dir="ltr">/api/v1/clients/{id}/reset-usage</code> | <code dir="ltr">clients:write</code> | ریست مصرف ثبت‌شده |
| <code dir="ltr">DELETE</code> | <code dir="ltr">/api/v1/clients/{id}</code> | <code dir="ltr">clients:write</code> | حذف سرویس |
| <code dir="ltr">GET</code> | <code dir="ltr">/api/v1/clients/{id}/subscription</code> | <code dir="ltr">subscriptions:read</code> | دریافت لینک اشتراک و QR |

## ۵ — ساخت سرویس نمونه
درخواست <code dir="ltr">POST</code> به مسیر <code dir="ltr">/api/v1/clients</code>:

~~~json
{
  "name": "Customer 123",
  "duration_days": 30,
  "quota_gb": 20,
  "note": "Order 123"
}
~~~

- <code dir="ltr">name</code> اجباری و حداکثر ۶۴ نویسه است.
- <code dir="ltr">duration_days</code> عدد صحیح ۱ تا ۳۶۵۰ است؛ حذف یا null یعنی بدون انقضا.
- <code dir="ltr">quota_gb</code> عدد صحیح ۱ تا ۱۰۰۰۰۰ است؛ حذف یا null یعنی نامحدود.
- <code dir="ltr">note</code> اختیاری و حداکثر ۳۰۰ نویسه است.

## ۶ — نمونهٔ درخواست با cURL
خواندن فهرست کاربران:

~~~bash
curl -H "Authorization: Bearer $VOID_API_TOKEN" \
  "https://YOUR-DASHBOARD-DOMAIN/api/v1/clients"
~~~

ساخت سرویس:

~~~bash
curl -X POST \
  -H "Authorization: Bearer $VOID_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Customer 123","duration_days":30,"quota_gb":20}' \
  "https://YOUR-DASHBOARD-DOMAIN/api/v1/clients"
~~~

کلید را در متغیر محیطی <code dir="ltr">VOID_API_TOKEN</code> نگه دار؛ آن را داخل فایل کد یا مخزن قرار نده.

## ۷ — ویرایش، تمدید و ریست مصرف
برای تغییر حجم یا تمدید سرویس به مسیر <code dir="ltr">PATCH</code> همان شناسه درخواست بده:

~~~json
{
  "duration_days": 30,
  "quota_gb": 50
}
~~~

ارسال null برای duration_days یعنی بدون انقضا و برای quota_gb یعنی حجم نامحدود. برای صفرکردن مصرف ثبت‌شده از مسیر reset-usage استفاده کن؛ این کار گزارش مصرف قبلی را ریست می‌کند.

## ۸ — مستندات تعاملی
پس از ورود به داشبورد، مسیرهای زیر در دسترس‌اند:
- <code dir="ltr">/api-docs</code> — Swagger UI
- <code dir="ltr">/api-docs/redoc</code> — ReDoc
- <code dir="ltr">/api-docs/openapi.json</code> — OpenAPI schema

## ۹ — خطاهای رایج
| کد | معنی |
|---|---|
| <code dir="ltr">401</code> | کلید ارسال نشده، نامعتبر یا لغوشده است |
| <code dir="ltr">403</code> | کلید مجوز لازم را ندارد |
| <code dir="ltr">404</code> | شناسه یا مسیر پیدا نشده است |
| <code dir="ltr">422</code> | ورودی با قواعد اعتبارسنجی سازگار نیست |
| <code dir="ltr">429</code> | محدودیت تعداد درخواست اعمال شده است |
| <code dir="ltr">503</code> | Xray نتوانسته عملیات مربوط به سرویس را اعمال کند |

## نکته‌های امنیتی و اندازه‌گیری
- کلیدهای API را بین سرویس‌ها مشترک نکن؛ برای هر ابزار کلید مستقل بساز.
- دسترسی خواندن را به ابزاری که فقط گزارش می‌گیرد بده.
- پاسخ هر عملیات نوشتن را بررسی کن؛ درخواست موفق به‌تنهایی به معنی تکمیل فرایند فروش نیست.
- نرخ traffic_bytes_per_second از تغییر مصرف ثبت‌شده محاسبه می‌شود و سرعت واقعی اینترنت کاربر نیست.
- سنجش تأخیر صفحهٔ اشتراک، پاسخ HTTP از سمت سرور است؛ پینگ تونل از دستگاه مشتری نیست.
- این API جایگزین API داخلی Xray یا راهکار مدیریت چند نود مستقل نیست.
