package com.ownkit.netops;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.util.TypedValue;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONObject;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URL;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * LanShare — إرسال صفحة التنزيل عبر شبكة الراوتر إلى جهاز مكتشف.
 *
 * التدفق:
 *   1) مسح الشبكة المحلية (/24) بحثاً عن أجهزة تفتح المنافذ
 *      الشائعة — وبخاصة وكيل NetOps على :8873.
 *   2) عند اختيار جهاز: الإرسال عبر AgentHost /api/invite
 *      → يفتح الجهاز المكتشف رابط صفحة التنزيل تلقائياً
 *      فيظهر له زر التنزيل (GitHub + بث محلي).
 *   3) إن لم يكن وكيل مستقبِل: مشاركة/نسخ الرابط يدوياً.
 *
 * يشغّل InstallPage (:8890) وAgentHost (:8873) عند فتح الشاشة،
 * ويزوقفهما بزر «إيقاف المستقبِل» — لا يعمل في الخفاء.
 */
public final class LanShare {

    static final int BG = HackSuite.BG;
    static final int PANEL = HackSuite.PANEL;
    static final int TEXT = HackSuite.TEXT;
    static final int SUB = HackSuite.SUB;
    static final int OUT = HackSuite.OUT;
    static final int LINE = HackSuite.LINE;
    static final int BOX = HackSuite.BOX;
    static final int CYAN = 0xFF4FC3F7;
    static final int GREEN = 0xFF39FF14;
    static final int AMBER = 0xFFF5A623;
    static final int GOLD = 0xFFC9A227;

    static final int[] SCAN_PORTS = {8873, 8890, 80, 443, 8080, 8000, 22, 5555, 9090};

    /** آخر هدف أُرسل إليه (يُعبَّأ تلقائياً من نتائج المسح). */
    static volatile String lastTarget = null;
    /** آخر وكيل مكتشف (أولوية في التعبئة). */
    static volatile String lastAgent = null;

    private LanShare() {
    }

    // ---------------------------------------------------------------- ui
    public static Button inject(final Activity activity, LinearLayout root, int color, int marginDp) {
        try {
            Button b = new Button(activity);
            b.setText("📤 إرسال عبر الشبكة · LanShare");
            b.setAllCaps(false);
            b.setTextColor(0xFF050506);
            b.setTextSize(13f);
            GradientDrawable g = new GradientDrawable();
            g.setCornerRadius(18f);
            g.setColor(color == 0 ? CYAN : color);
            b.setBackground(g);
            LinearLayout.LayoutParams lp;
            if (root.getOrientation() == LinearLayout.VERTICAL) {
                lp = new LinearLayout.LayoutParams(-1, -2);
            } else {
                lp = new LinearLayout.LayoutParams(0, -2, 1f);
            }
            int m = dp(activity, marginDp);
            lp.setMargins(m, m, m, m);
            b.setLayoutParams(lp);
            b.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    open(activity);
                }
            });
            root.addView(b);
            return b;
        } catch (Throwable t) {
            return null;
        }
    }

    public static void open(final Activity activity) {
        // ── تشغيل المستقبِل + صفحة التثبيت ──
        boolean pageOk = InstallPage.start(activity);
        boolean agentOk = AgentHost.start(activity);

        LinearLayout col = new LinearLayout(activity);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setBackgroundColor(BG);
        col.addView(HackSuite.header(activity, "📤", "إرسال عبر الشبكة · LanShare", CYAN));

        final TextView status = new TextView(activity);
        status.setTextColor(SUB);
        status.setTextSize(11f);
        status.setTypeface(Typeface.MONOSPACE);
        status.setPadding(dp(activity, 16), dp(activity, 4), dp(activity, 16), dp(activity, 4));
        status.setText(agentOk ? "● جاهز — اكتشف الأجهزة ثم اختر جهازاً لإرسال صفحة التنزيل"
                : "✗ تعذّر تشغيل المستقبِل (:8873)");
        col.addView(status);

        final TextView out = new TextView(activity);
        out.setTextColor(OUT);
        out.setTextSize(10.5f);
        out.setTypeface(Typeface.MONOSPACE);
        out.setTextIsSelectable(true);
        out.setPadding(dp(activity, 10), dp(activity, 10), dp(activity, 10), dp(activity, 10));
        GradientDrawable og = new GradientDrawable();
        og.setCornerRadius(dp(activity, 10));
        og.setColor(BOX);
        og.setStroke(dp(activity, 1), LINE);
        out.setBackground(og);

        String myIp = localIp(activity);
        StringBuilder banner = new StringBuilder();
        banner.append("╔═══════════════════════════════════════╗\n");
        banner.append("║   LAN SHARE — إرسال عبر شبكة الراوتر  ║\n");
        banner.append("╚═══════════════════════════════════════╝\n");
        banner.append("  صفحة التثبيت :8890 → ")
                .append(pageOk ? "✓ تعمل" : "✗ معطّلة").append('\n');
        banner.append("  وكيل الاستقبال :8873 → ")
                .append(agentOk ? "✓ يعمل" : "✗ معطّل").append('\n');
        if (myIp != null) {
            banner.append("  رابط صفحتي: http://").append(myIp).append(":8890/\n");
        } else {
            banner.append("  ✗ لا يوجد اتصال شبكة (فعّل WiFi)\n");
        }
        banner.append("  ─────────────────────────────────\n");
        banner.append("  1) اكتشف الأجهزة على الشبكة\n");
        banner.append("  2) اختر جهازاً ← يُفتح رابط\n");
        banner.append("     التنزيل على شاشته تلقائياً\n");
        banner.append("  · للجهاز بدون وكيل: شارك الرابط\n");
        out.setText(banner.toString());

        ScrollView scroll = new ScrollView(activity);
        scroll.addView(out);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(-1, 0, 1f);
        slp.setMargins(dp(activity, 12), dp(activity, 4), dp(activity, 12), dp(activity, 8));
        scroll.setLayoutParams(slp);
        col.addView(scroll);

        LinearLayout grid = new LinearLayout(activity);
        grid.setOrientation(LinearLayout.VERTICAL);
        grid.setPadding(dp(activity, 12), 0, dp(activity, 12), dp(activity, 12));

        grid.addView(HackSuite.tool(activity, "🔍 اكتشاف الأجهزة على الشبكة", CYAN,
                new Runnable() {
                    @Override public void run() {
                        runScan(activity, status, out);
                    }
                }));
        grid.addView(HackSuite.tool(activity, "📤 إرسال صفحة التنزيل إلى جهاز", GREEN,
                new Runnable() {
                    @Override public void run() {
                        askSend(activity, status, out);
                    }
                }));
        grid.addView(HackSuite.tool(activity, "📋 نسخ رابط صفحتي", GOLD,
                new Runnable() {
                    @Override public void run() {
                        String ip = localIp(activity);
                        if (ip == null) {
                            HackSuite.post(activity, out, "[!] لا يوجد اتصال شبكة.\n");
                            return;
                        }
                        copy(activity, "http://" + ip + ":8890/");
                        HackSuite.post(activity, out, "  📋 نُسخ: http://" + ip + ":8890/\n");
                    }
                }));
        grid.addView(HackSuite.tool(activity, "⏹ إيقاف المستقبِل (8873 · 8890)", 0xFFE63946,
                new Runnable() {
                    @Override public void run() {
                        AgentHost.stop();
                        InstallPage.stop();
                        HackSuite.post(activity, status, "■ تم إيقاف المستقبِل — لإعادة التشغيل أعد فتح الشاشة");
                        HackSuite.post(activity, out, "  ■ أُوقف المستقبِل (8873 + 8890)\n");
                    }
                }));

        col.addView(grid);

        new AlertDialog.Builder(activity)
                .setView(col)
                .setNegativeButton("إغلاق", null)
                .show();
    }

    // -------------------------------------------------------------- scan
    static void runScan(final Activity a, final TextView status, final TextView out) {
        final String my = localIp(a);
        if (my == null) {
            HackSuite.post(a, out, "[!] لا يوجد اتصال شبكة — فعّل WiFi أولاً.\n");
            return;
        }
        final String subnet = my.substring(0, my.lastIndexOf('.') + 1);
        final int selfLast;
        try {
            selfLast = Integer.parseInt(my.substring(my.lastIndexOf('.') + 1));
        } catch (NumberFormatException e) {
            return;
        }
        HackSuite.post(a, out, "\n══ SCAN " + subnet + "0/24 · ports "
                + joinPorts() + " ══\n");
        HackSuite.post(a, status, "… يمسح الشبكة — لا تغلق النافذة");
        new Thread(new Runnable() {
            @Override public void run() {
                long t0 = System.currentTimeMillis();
                final ConcurrentHashMap<Integer, List<Integer>> found =
                        new ConcurrentHashMap<Integer, List<Integer>>();
                ExecutorService pool = Executors.newFixedThreadPool(128);
                List<Future<?>> fs = new ArrayList<Future<?>>();
                for (int i = 1; i <= 254; i++) {
                    if (i == selfLast) continue;
                    final String host = subnet + i;
                    final int hi = i;
                    for (final int p : SCAN_PORTS) {
                        fs.add(pool.submit(new Runnable() {
                            @Override public void run() {
                                Socket s = new Socket();
                                try {
                                    s.connect(new InetSocketAddress(host, p), 250);
                                    List<Integer> l = found.get(hi);
                                    if (l == null) {
                                        l = Collections.synchronizedList(new ArrayList<Integer>());
                                        List<Integer> prev = found.putIfAbsent(hi, l);
                                        if (prev != null) l = prev;
                                    }
                                    l.add(p);
                                } catch (Throwable ignored) {
                                } finally {
                                    try { s.close(); } catch (Throwable ignored) {}
                                }
                            }
                        }));
                        if (fs.size() >= 400) {
                            HackSuite.await(fs);
                            fs.clear();
                        }
                    }
                }
                HackSuite.await(fs);
                pool.shutdown();
                try { pool.awaitTermination(30, TimeUnit.SECONDS); }
                catch (InterruptedException ignored) {}

                List<Integer> hosts = new ArrayList<Integer>(found.keySet());
                Collections.sort(hosts);
                StringBuilder sb = new StringBuilder();
                String agent = null;
                for (int h : hosts) {
                    List<Integer> ports = new ArrayList<Integer>(found.get(h));
                    Collections.sort(ports);
                    StringBuilder ps = new StringBuilder();
                    for (int k = 0; k < ports.size(); k++) {
                        if (k > 0) ps.append(',');
                        ps.append(ports.get(k));
                    }
                    String tag;
                    boolean isAgent = ports.contains(AgentHost.PORT);
                    if (isAgent) {
                        tag = "  ★ NetOps — جاهز لاستقبال التنزيل";
                        if (agent == null) agent = subnet + h;
                    } else if (ports.contains(80) || ports.contains(443)
                            || ports.contains(8080) || ports.contains(8000)) {
                        tag = "  خادم ويب";
                    } else if (ports.contains(22)) {
                        tag = "  SSH";
                    } else if (ports.contains(5555)) {
                        tag = "  ADB";
                    } else {
                        tag = "";
                    }
                    sb.append("  ").append(subnet).append(h)
                            .append(String.format(Locale.US, "  [%s]", ps))
                            .append(tag).append('\n');
                }
                long ms = System.currentTimeMillis() - t0;
                if (hosts.isEmpty()) {
                    sb.append("  (لا أجهزة مفتوحة — تأكد أن الطرف الآخر يفتح شاشة LanShare)\n");
                }
                sb.append("  ── ").append(hosts.size()).append(" جهاز /254 في ")
                        .append(ms).append(" ms · وكيل NetOps: ")
                        .append(agent == null ? 0 : 1).append('\n');
                HackSuite.post(a, out, sb.toString());
                HackSuite.post(a, status, "✓ انتهى المسح — "
                        + hosts.size() + " جهاز"
                        + (agent != null ? " · ★ وكيل مكتشف" : ""));
                if (!hosts.isEmpty()) {
                    lastTarget = subnet + hosts.get(hosts.size() - 1);
                }
                if (agent != null) lastAgent = agent;
            }
        }, "lanshare-scan").start();
    }

    static String joinPorts() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < SCAN_PORTS.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(SCAN_PORTS[i]);
        }
        return sb.toString();
    }

    // -------------------------------------------------------------- send
    static void askSend(final Activity a, final TextView status, final TextView out) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 16), dp(a, 8), dp(a, 16), dp(a, 8));
        col.addView(HackSuite.header(a, "📤", "إرسال صفحة التنزيل", GREEN));

        TextView hint = new TextView(a);
        hint.setText("IP الجهاز المكتشف — عند وجود وكيل NetOps سيفتح الرابط تلقائياً على شاشته");
        hint.setTextSize(11.5f);
        hint.setTextColor(SUB);
        hint.setPadding(0, dp(a, 6), 0, dp(a, 6));
        col.addView(hint);

        final EditText input = new EditText(a);
        String pre = lastAgent != null ? lastAgent
                : (lastTarget != null ? lastTarget : HackSuite.defaultTarget());
        input.setText(pre);
        input.setSingleLine(true);
        input.setTextColor(TEXT);
        input.setHintTextColor(SUB);
        input.setTypeface(Typeface.MONOSPACE);
        col.addView(input);

        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("▶ إرسال", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        String t = input.getText().toString().trim();
                        if (!t.isEmpty()) {
                            send(a, t, status, out);
                        }
                    }
                })
                .setNegativeButton("إلغاء", null)
                .show();
    }

    static void send(final Activity a, final String targetIp,
                     final TextView status, final TextView out) {
        final String my = localIp(a);
        if (my == null) {
            HackSuite.post(a, out, "[!] لا يوجد اتصال شبكة.\n");
            return;
        }
        final String url = "http://" + my + ":8890/";
        // تأكد أن صفحتنا المحلية تعمل
        if (!InstallPage.isRunning()) InstallPage.start(a);
        HackSuite.post(a, status, "… يرسل إلى " + targetIp);
        HackSuite.post(a, out, "\n── SEND → " + targetIp + "\n");
        new Thread(new Runnable() {
            @Override public void run() {
                boolean invited = false;
                String detail = "";
                try {
                    if (portOpen(targetIp, AgentHost.PORT, 800)) {
                        detail = postInvite(targetIp, url);
                        invited = detail.startsWith("200");
                    }
                } catch (Throwable t) {
                    detail = t.toString();
                }
                final boolean ok = invited;
                final String d = detail;
                if (ok) {
                    HackSuite.post(a, out,
                            "  ✓ وصلت الدعوة — فُتحت صفحة التنزيل على " + targetIp + "\n"
                            + "  الرابط: " + url + "\n");
                    HackSuite.post(a, status,
                            "✓ أُرسل — زر التنزيل ظاهر على " + targetIp);
                } else {
                    HackSuite.post(a, out,
                            "  ! لا وكيل مستقبِل على " + targetIp + ":" + AgentHost.PORT
                                    + (d.isEmpty() ? "" : "  (" + d + ")")
                                    + "\n  → شارك الرابط يدوياً أو انسخه\n"
                                    + "  الرابط: " + url + "\n");
                    HackSuite.post(a, status,
                            "⚠ لا مستقبِل — استخدم مشاركة/نسخ الرابط");
                }
                // نافذة المشاركة/النسخ في كلتا الحالتين
                a.runOnUiThread(new Runnable() {
                    @Override public void run() {
                        shareDialog(a, url, ok, targetIp);
                    }
                });
            }
        }, "lanshare-send").start();
    }

    static void shareDialog(final Activity a, final String url, boolean ok, String ip) {
        new AlertDialog.Builder(a)
                .setTitle(ok ? "✓ فُتحت الصفحة على " + ip : "رابط صفحة التنزيل")
                .setMessage(url + "\n\n"
                        + (ok
                        ? "زر التنزيل يظهر الآن على الجهاز المكتشف."
                        : "لم يُعثر على وكيل مستقبِل — أرسل الرابط للجهاز ليظهر له زر التنزيل."))
                .setPositiveButton("📤 مشاركة الرابط", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        try {
                            IntentShare(a, url);
                        } catch (Throwable ignored) {
                        }
                    }
                })
                .setNeutralButton("📋 نسخ", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        copy(a, url);
                    }
                })
                .setNegativeButton("إغلاق", null)
                .show();
    }

    static void IntentShare(Activity a, String url) {
        android.content.Intent s = new android.content.Intent(android.content.Intent.ACTION_SEND);
        s.setType("text/plain");
        s.putExtra(android.content.Intent.EXTRA_TEXT,
                "⬇ صفحة تنزيل NetOps — افتح الرابط:\n" + url);
        a.startActivity(android.content.Intent.createChooser(s, "إرسال رابط التنزيل"));
    }

    static void copy(Activity a, String text) {
        try {
            ClipboardManager cm = (ClipboardManager)
                    a.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("NetOps install link", text));
            }
        } catch (Throwable ignored) {
        }
    }

    // ------------------------------------------------------------ helpers
    static boolean portOpen(String ip, int port, int timeoutMs) {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress(ip, port), timeoutMs);
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            try { s.close(); } catch (Throwable ignored) {}
        }
    }

    static String postInvite(String ip, String url) throws Exception {
        JSONObject o = new JSONObject();
        o.put("url", url);
        o.put("from", "NetOps-LanShare");
        HttpURLConnection c = (HttpURLConnection)
                new URL("http://" + ip + ":" + AgentHost.PORT + "/api/invite").openConnection();
        c.setConnectTimeout(3000);
        c.setReadTimeout(5000);
        c.setRequestMethod("POST");
        c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        c.setDoOutput(true);
        OutputStream os = c.getOutputStream();
        try {
            os.write(o.toString().getBytes("UTF-8"));
        } finally {
            try { os.close(); } catch (Throwable ignored) {}
        }
        int code = c.getResponseCode();
        InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
        String body = "";
        if (in != null) {
            try {
                java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[2048];
                int n;
                while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
                body = bo.toString("UTF-8");
            } finally {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
        c.disconnect();
        return code + " " + body.trim();
    }

    /** أقرب عنوان IPv4 لهذا الجهاز (واجهة سارية غير loopback). */
    static String localIp(Context c) {
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            while (ifs.hasMoreElements()) {
                NetworkInterface ni = ifs.nextElement();
                try {
                    if (!ni.isUp() || ni.isLoopback()) continue;
                } catch (Throwable t) {
                    continue;
                }
                Enumeration<InetAddress> as = ni.getInetAddresses();
                while (as.hasMoreElements()) {
                    InetAddress a = as.nextElement();
                    if (a instanceof Inet4Address && !a.isLoopbackAddress()) {
                        String s = a.getHostAddress();
                        if (s != null && s.contains(".")) return s;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        // fallback: WifiManager
        try {
            android.net.wifi.WifiManager wm = (android.net.wifi.WifiManager)
                    c.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                int ip = wm.getConnectionInfo().getIpAddress();
                if (ip != 0) {
                    return String.format(Locale.US, "%d.%d.%d.%d",
                            ip & 0xff, (ip >> 8) & 0xff, (ip >> 16) & 0xff, (ip >> 24) & 0xff);
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    static int dp(Context c, int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                c.getResources().getDisplayMetrics());
    }
}
