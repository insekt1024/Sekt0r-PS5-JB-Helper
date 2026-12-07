# مجموعه ابزار SEKT0R AUTO JAILBREAK

یک ابزار خودکفا و چندسکویی برای میزبانی **WebKit autoloader** روی کامپیوتر شما (PS5: firmware 3.00 تا 13.60 از طریق تغییر مسیر `manuals.playstation.net`؛ PS4: PSPulse/GoldHEN 5.05 تا 13.52 از طریق صفحه راهنمای کاربر، با همان ماشین DNS+HTTPS) تا با اتصال کابل LAN و وارد کردن یک آدرس DNS روی کنسول، PS5 خود را جیلبریک کنید.

> ⚠️ **فقط برای امنیت و تحقیقات** — برای کنسول‌هایی که مالک آن‌ها هستید. هیچ محتوای دزدی شامل نیست. استفاده با ریسک خودتان (احتمال بن/کرد شدن brick). Firmware 14.00+ قابل جیلبریک نیست و PS5 قابل دانگرید نیست. به‌روزرسانی خودکار را خاموش کنید.

---

## قابلیت‌ها

- **دانلود تک‌کلیکی** — دریافت دارایی میزبان پین‌شده upstream (`itsPLK/ps5-webkit-autoloader` @ `v0.8.4`، تأیید SHA-256)، استخراج درخت سرویس، اعمال shimهای خودمیزبان + autoload overlay، و سپس FTP payload
- **یکپارچگی تأییدشده** — بررسی SHA-256، رهگیری manifest (repo/ref upstream + هش installer)، دروازه required-files قبل از انتشار درخت
- **رابط کاربری autoloader** — انتخاب فایل autoload `.elf` (installer elf به‌صورت پیش‌فرض انتخاب خودکار)، سوییچ auto-install، وضعیت زنده آخرین اتصال کنسول، نمایش نسخه سرویس‌شده، و بنر هشدار firmware (EN/FA)
- **پنل payload** — کشیدن و رها کردن / افزودن `.elf` (اعتبارسنجی جادوی ELF `\x7fELF`), نمایش hash + اندازه هر payload, ذخیره در `www/payloads/`
- **DNS محلی + HTTP/HTTPS** — هدایت دامنه‌های دفتر راهنمای سونی به PC شما؛ مسدود کردن دامنه‌های به‌روزرسانی
- **گواهی TLS خودامضا** — ساخت خودکار گواهی برای `manuals.playstation.net` (PS5 هشدار را می‌پذیرد)
- **GUI چندسکویی** — رابط تیره PySide6 (fallback tkinter), دوزبانه EN/FA
- **ABمهای ادمین** — تنظیم IP ثابت، بازیابی DHCP، افزودن قوانین فایروال (Windows UAC)
- **خودآزما CLI** — `python ps5_jb_helper_main.py --self-test` — دروازه سرتاسری headless (دانلود، سرویس، پروب DNS/HTTPS) با کد خروج
- **پیکربندی محور** — همه پارامترها در `config.json` (پورت‌ها، IPها، منابع upstream، payloadها)
- **معماری ماژولار** — جداسازی تمیز مسئولیت‌ها (v1.2.0)
- **کش DNS** — کش پاسخ برای عملکرد بهتر (v1.2.0)
- **اعتبارسنجی JSON Schema** — اعتبارسنجی config با پیام خطای دقیق (v1.2.0)

---

## شروع سریع

### Windows (توصیه‌شده)
```cmd
run.bat
```

### Python (هر OS)
```bash
python ps5_jb_helper_main.py
```

### خودآزما Headless (بدون نیاز به کنسول)
```bash
python ps5_jb_helper_main.py --self-test
# exit 0 = همه پروبهای DNS/HTTP/HTTPS موفق
```

### ساخت EXE مستقل (Nuitka onefile)
```bash
pip install -r requirements.txt nuitka
python build_nuitka.py
# خروجی: dist/SEKT0R-AUTO-JAILBREAK-TOOLKIT.exe
```

---

## استفاده

۱. **اتصال** کابل LAN بین PC و PS5 (یا هر دو به یک روتر)
۲. **اجرا** برنامه → انتخاب کارت شبکه
۳. **کلیک "۱ · دانلود / به‌روزرسانی"** — تا سبز شدن وضعیت "آماده"
۴. **کلیک "۲ · شروع سرور"** — DNS (۵۳)، HTTP (۸۰)، HTTPS (۴۴۳) شروع می‌شوند
۵. **روی PS5:**
   - Settings → Network → Set Up Internet Connection → Wired LAN → Advanced Settings
   - **کابل مستقیم:** کلیک "تنظیم IP ثابت (ادمین)" در برنامه، سپس روی PS5:
     - IP: `192.168.100.2`
     - Subnet: `255.255.255.0`
     - Gateway: `192.168.100.1`
   - **همان روتر:** IP خودکار بماند
   - DNS → Manual → DNS اصلی: **IP نمایش‌داده‌شده در برنامه** · فرعی: `0.0.0.0`
۶. **باز کردن** Settings → Guide & Tips → User's Guide → **پذیرش هشدار گواهی**
۷. **صفحه autoloader بارگذاری می‌شود** → فایل autoload انتخاب‌شده خودکار اجرا می‌شود (چند بار reload ممکن است لازم باشد). firmware پشتیبانی‌نشده بنر هشدار نشان می‌دهد.
۸. **بعد از موفقیت** → **PAYLOADS** برای افزودن/حذف payloadها (drag-and-drop) یا **FTP Server** (`ftpsrv-ps5.elf`)

برای تغییر payload بوت: **Autoload** combo (پیش‌فرض = آخرین installer elf مرحله‌بندی‌شده) + چک‌باکس **Auto-install** در پنجره اصلی. انتخاب در `config.json` ذخیره می‌شود (`payloads.autoload_elf`).

---

## firmware پشتیبانی‌شده

| بازه | اکسپلویت | وضعیت |
|------|----------|-------|
| ۳.۰۰ – ۱۳.۶۰ | WebKit autoloader (فقط نرم‌افزار) | ✅ پشتیبانی‌شده |
| ۱۴.۰۰+ | — | ❌ غیرممکن (بدون دانگرید) |

فهرست کامل در `config.json` → `firmware.supported`. GUI بنر هشدار نشان می‌دهد وقتی کنسول متصل firmware پشتیبانی‌نشده گزارش کند.

---

## Payloadها

| Payload | منظور |
|---------|-------|
| **webkit-autoloader-installer_v0.8.4.elf** | ورودی autoloader (از upstream مرحله‌بندی‌شده، انتخاب خودکار) |
| **shared/elfldr-ps5-v0.27-b57d0e9.elf** | بارگذار ELF (upstream `shared/`) |
| **shared/kexp-v0.8-24cf6e5.bin** | باینری اکسپلویت کرنل (upstream `shared/`) |
| **ftpsrv-ps5.elf** | سرور FTP برای انتقال فایل |
| webfile-manager.elf | وب‌فایل‌منیجر (owendswang/ps5-web-file-manager) |

Payloadهای اختیاری توسط **payload manager** مدیریت و از طریق UI دانلود می‌شوند. URL و SHA-256 منبع آن‌ها در `config/__init__.py` → `payloads.registry` ثبت شده‌اند (SHA-256 هنگام دانلود تأیید می‌شود مگر اینکه `null` باشد). payloadهای آپلوشده باید باینری ELF واقعی باشند (جادوی `\x7fELF` بررسی می‌شود؛ پسوند `.elf` کافی نیست).

---

## پورت‌های شبکه

| پورت | پروتکل | منظور |
|------|--------|-------|
| ۵۳ | UDP | DNS (هدایت دامنه‌های دفتر راهنمای سونی) |
| ۸۰ | TCP | HTTP (fallback) |
| ۴۴۳ | TLS | HTTPS (صفحه دفتر راهنما + autoloader) |

**تداخل پورت ۵۳؟** Windows ICS اغلب UDP 53 را نگه می‌دارد. ICS را غیرفعال کنید یا حالت کابل مستقیم + IP ثابت.

---

## کنفیگ

`config.json` را برای سفارشی‌سازی ویرایش کنید:
- upstream: URL دارایی میزبان پین‌شده + SHA-256، repo/ref اکسپلویت، ftpsrv، fallback میراثی WAK1360
- پورت‌ها، IP ثابت، DNS upstream
- payloadها: فهرست‌های required/optional، URLهای رجیستری، `autoload_elf`، `auto_install`، حداکثر اندازه آپلود
- تم GUI، رنگ‌ها، اندازه پنجره
- سطح لاگ، قالب

---

## ساختار پروژه

```
ps5-jb-helper/
├── ps5_jb_helper_main.py   # نقطه ورود اصلی (GUI + CLI خودآزما)
├── build_nuitka.py         # build ویندوز Nuitka onefile
├── ps5_jb_helper/          # بسته ماژولار
│   ├── config/             # بارگذاری و اعتبارسنجی config
│   ├── dns/                # سرور DNS با فیلتر دامنه
│   ├── http/               # سرورهای HTTP/HTTPS + طبقه‌بند firmware کنسول
│   ├── download/           # دانلودر مقاوم با retry و تأیید
│   ├── cert/               # مدیریت گواهی TLS
│   ├── network/            # اینترفیس شبکه و کمک‌های ادمین
│   ├── utils/              # لاگ، تأیید، ابزارها
│   ├── orchestrator/       # ارکستراسیون دانلود (staging → swap)
│   ├── payloads/           # مدیر payload (اعتبارسنجی ELF، رجیستری)
│   ├── gui/                # رابط PySide6 (پنل payload، کنترلهای autoload)
│   ├── selftest/           # خودآزمای سرتاسری
│   └── i18n/               # بین‌المللی‌سازی (EN/FA)
├── config.json             # همه پارامترهای قابل تنظیم
├── run.bat                 # لانچر ویندوز
├── ps5_jb_helper.spec      # spec بیلد PyInstaller
├── assets/
│   ├── manuals.crt         # گواهی TLS (خودکار)
│   └── manuals.key         # کلید TLS (خودکار)
└── www/                    # در زمان اجرا دانلود می‌شود (git-ignored)
    ├── index.html          # صفحه autoloader (overlay: autoload args + base href)
    ├── app.js, style.css   # ورود اپ upstream
    ├── src/                # ماژول‌های JS (firmware، helper، force-ready)
    ├── assets/             # CSS shim
    ├── payloads/           # payloadهای .elf/.bin + payloads.json
    ├── shared/             # elfldr + kexp (upstream)
    ├── vendor/wobkot/      # wobkit وندور‌شده (upstream)
    └── offsets/            # آفست‌های firmware (3.00–13.60)
```

---

## پیش‌نیازها

- Python 3.9+ (tkinter به‌صورت پیش‌فرض)
  - **پیش‌فرض لازم:** `cryptography` برای TLS خودکار.
    ```bash
    pip install -r requirements.txt
    ```
  - بدون آن، `assets/manuals.crt` + `manuals.key` را دستی قرار دهید.
- `PySide6>=6.7` — GUI پیش‌فرض (fallback tkinter اجرا می‌شود)
- `pooch` — دانلود payload/صفحه میزبان با checksum و retry
- Nuitka — فقط برای `python build_nuitka.py`

---

## بیلد از سورس

```bash
git clone <repo>
cd ps5-jb-helper
python -m pytest -q                        # تست‌های واحد و یکپارچگی
python ps5_jb_helper_main.py --self-test   # دروازه سرتاسری زنده
python build_nuitka.py                     # dist/SEKT0R-AUTO-JAILBREAK-TOOLKIT.exe
```

---

## عیب‌یابی

| مشکل | راه‌حل |
|------|--------|
| "پورت ۵۳ bind نشد" | Windows ICS را غیرفعال کنید یا Run as Admin + قوانین فایروال |
| "PS5 DNS را resolve نمی‌کند" | IP برنامه با Primary DNS روی PS5 بخواند؛ IPv6 را روی PS5 خاموش کنید |
| "هشدار گواهی روی PS5" | طبیعی — بپذیرید (خودامضا برای `manuals.playstation.net`) |
| "صفحه autoloader هنگ میکند" | چند بار reload؛ شرط مسابقه‌ای WebKit طبیعی است |
| "بنر firmware پشتیبانی‌نشده" | کنسول زیر 3.00 یا 14.00+ است — چیزی برای اجرا نیست |
| "اپلود رد شد" | فایل ELF نیست — فقط payloadهای جادوی `\x7fELF` |
| "دانلود ناموفق" | اینترنت؛ محدودیت GitHub؛ retry خودکار ۳x |
| "کارت شبکه پیدا نشد" | IPv4 روی PC؛ دکمه Refresh |

---

## مجوز

MIT (این کد). محتوای upstream مجوز اصلی خود را حفظ می‌کند:
- **ps5-webkit-autoloader** (itsPLK) — مجوز upstream
- **wobkot (Wobkot)** — مجوز upstream (vendored در `www/vendor/wobkot`)
- **WAK1360-Relapse** — GPL-3.0 (fallback میراثی، `config.json` → `upstream.legacy_fallback`)
- **ftpsrv** — مجوز upstream

---

## قدردانی

- **WebKit autoloader** — itsPLK
- **اکسپلویت Relapse (fallback میراثی)** — arg0WAK, TheOfficialFloW, et al.
- **ftpsrv** — ps5-payload-dev
- **پژوهش Jailbreak PS5** — جامعه PS5

---

## دیسکلیمر

**فقط برای اهداف آموزشی/پژوهشی امنیت.** فقط روی کنسول‌هایی که مالک آن‌ها هستید استفاده کنید. Jailbreaking ممکن است با ToS سونی تضاد کند، ریسک بن دائمی از PSN و brick دستگاه. نویسندگان هیچ مسئولیتی نمی‌پذیرند.