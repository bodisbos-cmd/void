# مشارکت و توسعهٔ Void

این راهنما برای توسعه‌دهنده‌هایی است که می‌خواهند کد را بررسی، اجرا یا اصلاح کنند. برای استفادهٔ عادی از پنل، به [راهنمای شروع و نصب](docs/DEPLOY_FA.md) مراجعه کن.

## پیش‌نیازها

- Python 3.12 برای اجرای تست‌های پایتون؛ همین نسخه در CI استفاده می‌شود.
- Docker Engine و Docker Buildx برای ساخت و آزمایش کانتینر واقعی.
- Git و یک حساب GitHub برای ساخت شاخه و Pull Request.
- دسترسی به شبکه برای دریافت وابستگی‌های Python و باینری رسمی Xray در زمان ساخت Docker.

## دریافت پروژه

~~~bash
git clone https://github.com/bodisbos-cmd/void.git
cd void
~~~

برای تغییرات، مستقیماً روی شاخهٔ main کار نکن. یک شاخهٔ مستقل بساز:

~~~bash
git switch -c feat/short-change-name
~~~

نمونهٔ نام شاخه: fix/mobile-sidebar، docs/setup-guide و test/subscription-flow.

## اجرای محلی

### اجرای کانتینر

روش پیشنهادی برای نزدیک‌بودن محیط توسعه به استقرار:

~~~bash
docker build --pull -t void:local .
docker run --rm -p 8080:8080 -e COOKIE_SECURE=0 -v "$PWD/data:/data" void:local
~~~

سپس پنل را در http://localhost:8080 باز کن. COOKIE_SECURE=0 فقط برای HTTP محلی است؛ در استقرار عمومی باید HTTPS و کوکی امن فعال باشند. مسیر داده را پاک نکن؛ دیتابیس و اطلاعات عملیاتی در Volume نگه‌داری می‌شوند.

### اجرای تست‌های پایتون

~~~bash
python -m venv .venv
~~~

Linux/macOS:

~~~bash
source .venv/bin/activate
~~~

Windows PowerShell:

~~~powershell
.venv\Scripts\Activate.ps1
~~~

سپس:

~~~bash
python -m pip install -r requirements.txt pytest httpx httpx2
python -m compileall -q app tests
pytest -q
~~~

تست‌های کامل CI علاوه بر تست پایتون، Docker image را می‌سازند، Xray و مسیرهای انتقال را در کانتینر واقعی بررسی می‌کنند، پایداری Volume پس از restart را می‌سنجند و Mount Path سفارشی را آزمایش می‌کنند. اجرای صرف pytest جایگزین این smoke testها نیست.

## بررسی امنیت و مستندات

برای اجرای دستی بررسی‌های امنیتی مشابه CI:

~~~bash
python -m pip install --upgrade pip pip-audit bandit
pip-audit -r requirements.txt
bandit -r app -ll
~~~

راهنماهای مرتبط:
- [معماری و ساختار فایل‌ها](docs/ARCHITECTURE_FA.md)
- [نصب Docker و Compose](docs/DEPLOY_DOCKER_FA.md)
- [استقرار روی Railway](docs/DEPLOY_FA.md)
- [API خارجی](docs/API_FA.md)
- [بات فروش داخلی تلگرام](docs/SALES_BOT_FA.md)
- [عملکرد و محدودیت سنجش سرعت](docs/PERFORMANCE_FA.md)
- [ماتریس امکانات و محدودیت‌ها](docs/FEATURE_MATRIX_FA.md)

## قواعد مهم توسعه

1. تغییر schema دیتابیس باید با مهاجرت سازگار با داده‌های قبلی و تست همراه باشد.
2. منطق دسترسی را در سمت سرور enforce کن؛ مخفی‌کردن دکمه در رابط به‌تنهایی مجوز امنیتی نیست.
3. قبل از تغییر لینک اشتراک یا مسیرهای Xray، مسیر نهایی را با کلاینت واقعی بررسی کن.
4. توکن بات، کلید API، UUID، لینک اشتراک، رمز و فایل بکاپ واقعی را وارد تست، اسکرین‌شات، issue یا commit نکن.
5. برای UI، موبایل باریک، تبلت، دسکتاپ و حالت Desktop Site مرورگر موبایل را در نظر بگیر.
6. مسیرها و پروفایل‌های آزمایشی را صریحاً برچسب بزن؛ آن‌ها را قابلیت پایدار معرفی نکن.
7. هیچ سقف قابل‌تنظیم برای تعداد کاربر یا اتصال هم‌زمان هر کانفیگ به پروژه اضافه نکن؛ این مورد در محدودهٔ امکانات فعلی نیست.
8. تغییرات مستندات باید وضعیت واقعی کد، تست و استقرار را از هم جدا نگه دارند.

## گردش کار Pull Request

1. یک شاخهٔ مستقل از آخرین main بساز.
2. تغییر را در کوچک‌ترین محدودهٔ منطقی نگه دار و تست‌های مرتبط را اجرا کن.
3. README یا راهنمای مربوط را در صورت تغییر رفتار به‌روز کن.
4. در Pull Request، هدف، فایل‌های اصلی، ریسک‌ها و روش تست را توضیح بده.
5. منتظر موفقیت workflowهای Tests، Security audit و Visual preview بمان.
6. هیچ تغییری را بدون بررسی و اجازهٔ صریح در main ادغام یا روی Railway منتشر نکن.

پیش از ارسال PR از [قالب Pull Request](.github/PULL_REQUEST_TEMPLATE.md) استفاده کن. تصاویر بررسی بصری باید از fixtureهای ساختگی CI باشند، نه از حساب، داده یا سرور واقعی.
