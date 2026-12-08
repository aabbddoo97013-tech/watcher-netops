package com.ownkit.netops;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;

/**
 * InviteOpen — ترقية صغيرة في AgentHost الأصلي:
 * عند وصول دعوة /api/invite يُستدعى هذا لفتح رابط صفحة
 * التنزيل تلقائياً على الجهاز المكتشف — فيظهر زر التنزيل.
 *
 * (تُضاف سطراً واحداً invoke-static في نهاية معالجة الدعوة
 *  داخل AgentHost.handle — انظر smali-patches/)
 */
public final class InviteOpen {

    private InviteOpen() {
    }

    /** يفتح الرابط في المتصفح — يتجاهل أي شيء ليس http(s). */
    public static void open(String url) {
        try {
            if (url == null || url.trim().isEmpty()) return;
            url = url.trim();
            if (!url.startsWith("http://") && !url.startsWith("https://")) return;
            Context c = NetOpsApp.context();
            if (c == null) return;
            Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            c.startActivity(i);
        } catch (Throwable ignored) {
        }
    }
}
