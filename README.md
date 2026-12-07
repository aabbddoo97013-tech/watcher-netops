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

SHA256: `a1ba97ae7673f8746743b687b20a13ec798f23736efed886346a93530318b8a8`
