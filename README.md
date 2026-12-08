# NetOps · NOCTURNE PRO

## Download — v4.2 Agent

**[NetOps-4.2-Agent.apk](../../releases/latest)** · release `netops-4.2-agent`

```
SHA-256: bcc3cb183a5350f51deaf31d7d1fb5e1c190e44c3611f2ceff64a25f6e14fe1a
```

## v4.2 — consent-based remote agent (like TeamViewer)

Two roles in one APK (OpsCenter → WORKSPACE):

**📡 وكيل — هذا الجهاز** (target)
- Starts LAN agent on port 8873
- Shows 6-digit pairing code + IP
- Visible consent dialog for every screen request
- One-tap stop · no hidden mode · no self-propagation

**🎮 التحكم بوكيل** (controller)
- Enter agent IP + pairing code
- Device info · app list · files · **screen (with OS consent)** · toast

### Safeguards
- Pairing code required · system MediaProjection dialog each capture
- Agent only runs when user opens it · always stoppable
- No silent install · no permission bypass · no worm

Authorized admin of devices you own / have written permission.

## v4.3 — LAN SEND (consent install)

- **`LanShare`** — إرسال الوكيل على الشبكة:
  - كشف أجهزة وكيل على `:8873`
  - **دعوة** → نافذة موافقة تظهر **على شاشة الجهاز الهدف**، عند القبول يعود رمز الاقتران ويتصل التحكم تلقائياً
  - **صفحة تثبيت** محلية (`:8890`) + رابط GitHub للتنزيل الطوعي
- **`AgentHost /api/invite`** — يستقبل الدعوة ويعرض الاتصال والقبول/الرفض (45 ثانية)
- حدود Android معلنة في الواجهة: لا نافذة تثبيت قسرية على هاتف غريب

`📤 إرسال الوكيل` في OpsCenter → WORKSPACE.

SHA256: `90f9b21d917f1d1930851ed15e33f6c2c0957a96fa21a75171f69703e153db27`


### v4.3 fix (re-upload)
- versionCode **43** / versionName **4.3**
- persistent keystore `netops.keystore` (subject CN=NetOps)
- SHA-256: `90f9b21d917f1d1930851ed15e33f6c2c0957a96fa21a75171f69703e153db27`
- إذا كان لديك NetOps قديم مثبّت: **أزله أولاً** ثم ثبّت هذا (التوقيع ثابت الآن لكل الإصدارات القادمة)

## v4.3.1 — FIX install (full dex restored)

- **المشكلة:** نسخة 4.3 السابقة كانت تستبدل `classes.dex` الأصلي (751 فئة) بمخرجات D8 صغيرة → تطبيق ناقص + فشل تثبيت.
- **الإصلاح:** الإبقاء على `classes.dex` الأصلي كاملًا + حقن كود جديد في `classes2.dex`
- versionCode **44** / versionName **4.3.1**
- توقيع ثابت CN=NetOps
- SHA-256: `53a0a70bcf0c26524ae6b96693974e97563443c533333aece9381b27653a0f38`

**قبل التثبيت:** أزل أي NetOps/BLACK OPS قديم من الإعدادات ← التطبيقات، واحذف ملفات APK القديمة من التنزيلات.

## v4.4 Fresh — package rename install fix
- package **com.ownkit.netox** (جديد — يتجاوز أي تعارض توقيع/بقايا)
- versionCode 45 / versionName 4.4
- SHA-256: `309a740970f23120729cf6c6b9d43652c69b61f7f0ec740f2dc28fdbfc429a6b`

## v4.4.1 Clean — no duplicate classes
- package com.ownkit.netox / versionCode 46 / 4.4.1
- classes2 contains ONLY new classes (no DeviceOps/HackSuite/ProSuite/ScreenGrab defs)
- SHA-256: `9670e21d7b08bdd5f851efd5cca0748943df72c0f59362f433cd7c0cc73433e2`

## v4.5 Samsung
- package com.ownkit.netox / versionCode 50 / 4.5
- SHA-256: `43f58990e86bc02b7213d8bf358039a39cc7d8f1d7de464c56d7bcea8c875ae1`

## v4.6 Fix — black screen
- **سبب الشاشة السوداء:** حذف DeviceOps/ProSuite/HackSuite/ScreenGrab بالخطأ من classes2
- **الإصلاح:** classes2 = كل الفئات (156) بدون تكرار مع classes.dex الأصلي (749)
- package com.ownkit.netox / versionCode 51 / 4.6
- SHA-256: `a49942d82f8fe9bf0da2395c95b9a9d3199b9942eb071188ec336b0840fb39ca`

## LanShare — إرسال صفحة التنزيل عبر شبكة الراوتر (كود مصدري جديد)

ثلاث فئات جديدة في `src/com/ownkit/netops/`:

### `LanShare` — الواجهة والإرسال
- زر **`📤 إرسال عبر الشبكة · LanShare`** في:
  - BLACK OPS → COMMAND → **`📤 LAN SHARE`**
  - حزمة الاستطلاع الكامل → **`📤 إرسال عبر الشبكة (LanShare)`**
- **مسح الشبكة** `/24` على المنافذ `8873,8890,80,443,8080,8000,22,5555,9090` (128 خيط، 250ms)
  — يعرض الأجهزة المكتشفة ويعلّم **★ NetOps — جاهز لاستقبال التنزيل**
- **الإرسال:** عند اختيار جهاز → `POST http://<device>:8873/api/invite`
  بالرابط `http://<مرسل>:8890/` → تُفتح صفحة التنزيل تلقائياً على شاشة الجهاز المكتشف
- **احتياطي:** إن لم يكن وكيل مستقبِلاً → نافذة **مشاركة الرابط / نسخه** يدوياً
- روابط محلية للتحقق من عنوان IPv4 الحقيقي للجهاز (NetworkInterface + WifiManager)

### `InstallPage` — الصفحة `:8890`
- صفحة RTL داكنة (بأسلوب التطبيق) بزرَّي تنزيل:
  - **⬇ تنزيل من GitHub** → أحدث APK من إصدارات المستودع
  - **⬇ تنزيل من جهاز المرسل — شبكة محلية** → `/file` يبثّ ملف APK
    من `sourceDir` للجهاز المرسل مباشرة (بدون إنترنت) — وإن تعذّر → توجيه 302 إلى GitHub
- يُشغَّل عند فتح شاشة LanShare ويُطفأ بزر «إيقاف المستقبِل»

### `AgentHost` — الوكيل `:8873`
- `GET /` → حالة JSON (`service: lanshare-agent`)
- `POST /api/invite` → يستقبل `{"url":…}` ويفتح الرابط فوراً على الجهاز
  (`ACTION_VIEW`) — **فيظهر زر التنزيل للمستخدم**
- رفض الروابط غير `http(s)://` · مسار احتياطي `GET /api/invite?url=…`
- يعمل فقط عندما يفتح المستخدم شاشة LanShare — زر إيقاف ظاهر (لا وضع خفي)

### الحوكمة
- الإرسال والاستقبال متبادلان وطوعيان — لا تثبيت قسري ولا انتشار ذاتي
- الأزرار الثلاثة: اكتشاف / إرسال / نسخ + زر إيقاف المستقبِل
- تحققت الترجمة (`javac` صفر أخطاء) واختبارات الخادم (صفحة، دعوة، رفض رابط خبيث)
