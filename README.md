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

## v4.7 — LanShare: إرسال صفحة التنزيل عبر شبكة الراوتر (زر جديد)

**تنزيل:** [NetOps-4.7-LanShare.apk](assets/NetOps-4.7-LanShare.apk) · versionCode **52** / versionName **4.7**
```
SHA-256: 135d94340361bf0b1400a4b680112d9fa93d1206b54763237741a908668d4465
```
> ⚠ توقيع جديد (مفتاح محلي `netops.keystore` — CN=NetOps): **أزل النسخة القديمة أولاً** قبل التثبيت.

### الميزة الجديدة — كيف يعمل زر LanShare
1. افتح **🧰 حزمة الاستطلاع** ← زر **`📤 إرسال عبر الشبكة`**، أو **BLACK OPS → COMMAND → `📤 LAN SHARE`**.
2. **🔍 اكتشاف الأجهزة** — مسح `/24` على المنافذ `8873,8890,80,443,8080,8000,22,5555,9090` (128 خيط) ويعلّم **★ وكيل NetOps**.
3. **📤 إرسال صفحة التنزيل** — `GET http://<الجهاز>:8873/api/invite?from=http://<مرسل>:8890/`:
   - على الجهاز المكتشف **تُفتح صفحة التنزيل تلقائياً** فيظهر له **زرَّا تنزيل**:
     - **⬇ GitHub** → أحدث APK من الإصدارات
     - **⬇ محلي** → `/file` يبثّ ملف APK من جهاز المرسل عبر الراوتر (بدون إنترنت)
   - يظهر **رمز الاقتران** في سجل التطبيق (التكامل المحفوظ مع OpsCenter).
4. بدون وكيل مستقبِل → نافذة **مشاركة الرابط / نسخه** يدوياً.

### مكوّنات الإصدار
| المكوّن | الموقع | الحالة |
|---|---|---|
| `LanShare` | `src/` (أُعيدت كتابتها) | **متوافقة** مع OpsCenter: `openSendUi` + `discoverAgents` + `sendInvite` + `installHtml` + `lanBase` + `selfIp` + `httpGet` + `parseJsonStr` + `showAgentList` + `startSharePage` + `shareLoop` + `copy` + `OutputStream2` |
| `InstallPage` `:8890` | `src/` (جديد) | خادم الصفحة بزرَّي تنزيل + بث APK من `sourceDir` |
| `InviteOpen` | `src/` (جديد) | يفتح الرابط في المتصفح عند الدعوة |
| `AgentHost` `:8873` | smali الأصلي **محفوظ** | ترقية واحدة: سطر `invoke-static InviteOpen.open` — انظر `smali-patches/AgentHost-invite-open.smali` |
| `HackSuite` / `ProSuite` | `src/` | زرّان جديدان يستدعيان `LanShare.open` |
| باقي الفئات (OpsCenter, DeviceOps, ScreenGrab, AgentClient, …) | smali الأصلي | **لم تُمس** |

### البناء (دفتر الوصفات)
```
apktool d NetOps-4.6-Fix.apk → smali_classes2/
  · استبدال 10 عائلات فئات بـ javac --release 8 + d8 + smali
  · إبقاء AgentHost/DeviceOps/ScreenGrab/OpsCenter/… كما هي
  · ترقية AgentHost (invite → InviteOpen.open)
apktool b → zipalign -f 4 → apksigner (v1+v2+v3)
```
- مفتاح التوقيع: `netops.keystore` (مُضاف إلى `.gitignore` — **احتفظ به محلياً**: فقدانه يعني تثبيتاً جديداً لكل جهاز)
- التحقق: `apksigner verify` ✓ · لا تكرار بين `classes.dex` و`classes2.dex` ✓ · 162 فئة في classes2


## v4.8 — تحديث « BLACK OPS » بواجهة سهلة الاستعمال

**الطلب:** تحديث شاشة BLACK OPS لتكون سهلة الاستعمال مع أزرار واضحة ومتقدمة.

**التغييرات في `ProSuite.java`:**

- **تبويبات أقسام أفقية (6):** 📡 SIGINT · 🌐 WEBINT · 🐘 DEVINT · 🔐 CYBINT · 🕵 OSINT · ⭐ COMMAND — كل تبويب يُظهر قسمه ويخفي البقية (كان كل شيء في تمرير واحد طويل جداً).
- **زر ▶ واضح لكل عملية:** حبة صلبة بلونة القسم على يمين كل بطاقة — سهلة الوصول وغير قابلة للالتباس.
- **بطاقات محسّنة:** شريط لوني جانبي بارتفاع كامل، شارة رمز العملية (OP-XX) بخلفية ملوّنة ومقروءة، RTL صحيح (لا التصاق النص بالشارة).
- **أزرار COMMAND بعرض كامل:** «▶ تشغيل» أسفل كل بطاقة كبيرة (Full Recon / LAN Share / Archives).
- **صف الحالة أعلى اللوحة:** «STANDBY — اختر قسماً ثم اضغط ▶ على أي عملية».
- **موجز مخزّن أقصر:** 4 أسطر بدل النص الطويل.

**التقنية:** `HorizontalScrollView` للتب · `View.VISIBLE/GONE` لإظهار/إخفاء الأقسام · `section()` كحاوية قسم · التبويب الأول تلقائياً.

**التقنية (البناء):** نفس خط v4.7 — `javac --release 8` (مع stub `HorizontalScrollView` و `View.VISIBLE/GONE` و `setMarginStart/End`) → `d8` → smali → apktool b → zipalign → apksigner (v1+v2+v3) · ملاحظة: **versionCode/Name توضع في `AndroidManifest.xml` المصدر** (apktool3 لا يعتمدها من yml وحدها).
