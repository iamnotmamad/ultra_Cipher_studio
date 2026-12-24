<div dir="rtl">

# 🔐 Ultra Cipher Pro 2.0

### استودیوی حرفه‌ای رمزنگاری — رابط گرافیکی · ترمینال (TUI) · خط فرمان (CLI) · API

رمزنگاری متن و فایل با AES-256-GCM، مدیریت امن کلید، پروژه‌های رمزنگاری‌شده (`.ucp`)،
بازیابی پس از خرابی و سازگاری کامل با نسخه ۱.x — حالا با کد ماژولار و چهار رابط کاربری.

🇬🇧 **English:** [README.md](README.md)

---

## ✨ قابلیت‌ها

- 🔐 رمزنگاری واقعی **AES-256-GCM** برای متن و فایل (استریم، مخصوص فایل‌های حجیم)
- 🖥 رابط گرافیکی دسکتاپ با **PySide6 (Qt)**، فونت **وزیرمتن** و آیکون‌های SVG
- ⌨️ رابط ترمینالی (TUI با Textual) و خط فرمان کامل (CLI)
- 🌐 **REST API** بدون وضعیت (FastAPI) با احراز هویت اختیاری `X-API-Key`
- 🔑 تولید کلید مستر با CSPRNG (`secrets`) — طول ۱۰۰۰ کاراکتر، سازگار با فرمت قدیم
- 📁 پروژه‌های `.ucp` با کلید رمزنگاری‌شده توسط رمز پروژه (هرگز Plaintext ذخیره نمی‌شود)
- 💾 بازیابی خودکار پس از کرش (فایل‌های `0600`، بدون حذف هنگام خروج)
- 📂 سازگاری خواندن فایل‌های نسخه ۱.x ‏(v1/v2 و متن قدیمی) — رمزنگاری جدید همیشه AES است
- 🛡 بررسی امنیتی مشورتی سیستم (بدون مسدود کردن کاربر)
- 🧩 معماری ماژولار: یک هسته مشترک (`CipherService`) زیر هر چهار رابط

## 🎬 نمایش‌ها

### خط فرمان (CLI)

![CLI demo](assets/demo/cli.gif)

### ترمینال (TUI)

![TUI demo](assets/demo/tui.gif)

### رابط گرافیکی (GUI)

![GUI demo](assets/demo/gui.gif)

## 🚀 نصب و اجرا

```bash
pip install .            # هسته + CLI
pip install ".[gui]"     # + رابط گرافیکی
pip install ".[tui]"     # + رابط ترمینالی
pip install ".[api]"     # + REST API
pip install ".[all]"     # همه‌چیز

ultra-cipher gui         # برنامه دسکتاپ
ultra-cipher tui         # ترمینال
ultra-cipher serve       # API روی http://127.0.0.1:8000
python app.py            # لانچر قدیمی (همان GUI جدید)
```

```bash
ultra-cipher keygen --charset ascii --out my.key
ultra-cipher encrypt-text --text "سلام دنیا 🔐" --key-file my.key --out ct.txt
ultra-cipher encrypt-file report.pdf --key-file my.key
ultra-cipher decrypt-file report.pdf.enc --key-file my.key
ultra-cipher security-check --json
```

## 🛡 امنیت

- AES-256-GCM + PBKDF2-HMAC-SHA256 با ۶۰۰٬۰۰۰ تکرار، Salt و IV تصادفی برای هر داده
- فرمت فایل v3 با نسخه ۱.x کاملاً سازگار است (دوطرفه)
- کلید مستر در پروژه فقط به‌صورت رمزنگاری‌شده ذخیره می‌شود؛ رمز پروژه اجباری است
- API بدون ذخیره‌سازی کلید/متن — خروجی در لاگ ثبت نمی‌شود

## 📂 ساختار پروژه

```
src/ultra_cipher/
  crypto.py   legacy.py   keys.py   project.py
  service.py  storage.py  security.py  config.py  errors.py
  cli.py  api.py  tui.py  gui/ (PySide6 + Vazirmatn + icons)
tests/                     تست‌های هسته، CLI و API
```

## 🧪 توسعه

```bash
pip install -e ".[all,dev]"
python -m pytest
```

## 📜 مجوز

MIT — فایل `LICENSE` را ببینید.

<div align="center">

**امنیت، حق مسلم هر کاربر است.**

</div>

</div>


---

## 🔗 Persia Bot — Find us everywhere · پرشیا بات رو همه‌جا پیدا کنین

- **GitHub:** [@iamnotmamad](https://github.com/iamnotmamad)
- **Telegram channel · کانال تلگرام:** [@persiabot_org](https://t.me/persiabot_org)
- **Instagram · اینستاگرام:** [@persia.bot.official](https://www.instagram.com/persia.bot.official/)
- **Twitter/X · توییتر:** [@persiabot](https://x.com/persiabot)
- **YouTube · یوتیوب:** [@persiabot](https://youtube.com/@persiabot)
- **Hugging Face:** [@mamadmm](https://huggingface.co/mamadmm)
- **Simorgh on Cafe Bazaar · سیمرغ در کافه‌بازار:** [org.persia.simorgh.lab](https://cafebazaar.ir/app/org.persia.simorgh.lab)
- **Simorgh on Myket · سیمرغ در مایکت:** [org.persia.simorgh.lab](https://myket.ir/app/org.persia.simorgh.lab)
