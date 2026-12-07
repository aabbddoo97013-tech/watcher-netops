# Watcher · NetOps

مستودع [Watcher](https://github.com/thalesgroup-cert/Watcher) الحقيقي (AGPL-3.0) مع وحدة
**NetOps** مدمجة داخله: اكتشاف mDNS / SSDP / ONVIF / ARP، مسح ٣٩ منفذاً، فحوصات انكشاف
مع الدليل الخام، ومطابقة الأجهزة بقائمة CISA KEV — كل ذلك داخل واجهة Watcher نفسها.

## تشغيل سريع

```bash
cd watcher-src/Watcher/Watcher
pip install -r requirements.txt
./start.sh                 # http://localhost:9200
```

ثم افتح `http://<ip-الجهاز>:9200/netops/` أو من القائمة: **NetOps · Local Network**.

## النشر على Render

المستودع يحتوي `render.yaml` و`watcher-netops-platform/Dockerfile`.
اربط المستودع بـ Render → **New → Blueprint** → Apply.
تحصل على `https://<اسم-المشروع>.onrender.com/netops/`.

## البنية

| المسار | المحتوى |
|---|---|
| `watcher-src/` | مستودع Watcher كاملاً + وحدة `netops_local` |
| `watcher-netops-platform/` | ملفات النشر (Dockerfile · render.yaml · fly.toml · docker-compose) |

## الترخيص

Watcher مرخّص **AGPL-3.0** — انظر `watcher-src/LICENSE`.
الوحدة `netops_local` إضافة داخل المشروع نفسه وتخضع لنفس الترخيص.
المصدر الأصلي: <https://github.com/thalesgroup-cert/Watcher>
