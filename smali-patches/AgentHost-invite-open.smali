# ─────────────────────────────────────────────────────────────
# AgentHost — ترقية فتح صفحة التنزيل عند وصول دعوة
# الملف: smali_classes2/com/ownkit/netops/AgentHost.smali
# الطريقة: فرع /api/invite داخل handle(Ljava/net/Socket;)V
#
# السياق الأصلي (بعد قراءة معامل from ومعالجة null):
#
#     const-string v0, "unknown"
#
#     .line 194
#     :cond_8
#     new-instance v3, Ljava/lang/Object;
#
# أضف سطراً واحداً بعد الملصق :cond_8 (تسمية الملصق قد
# تختلف حسب إصدار smali — الملصق بعد .line 194 مباشرة):
#
#     :cond_8
#     invoke-static {v0}, Lcom/ownkit/netops/InviteOpen;->open(Ljava/lang/String;)V
#
#     new-instance v3, Ljava/lang/Object;
#
# النتيجة: عند POST /api/invite?from=http://<المرسل>:8890/
# يفتح الجهاز المكتشف رابط صفحة التنزيل تلقائياً فيظهر له
# زر التنزيل (GitHub + بث محلي).
# المُستدعى: com.ownkit.netops.InviteOpen.open(String)
# ─────────────────────────────────────────────────────────────
