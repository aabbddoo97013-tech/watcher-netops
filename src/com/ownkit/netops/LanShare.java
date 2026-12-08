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

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URL;
import java.net.URLEncoder;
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
 * التدفق (v4.7):
 *   1) مسح الشبكة المحلية /24 بحثاً عن وكيل NetOps (:8873).
 *   2) إرسال دعوة sendInvite → http://&lt;device&gt;:8873/api/invite?from=&lt;صفحتي&gt;
 *      → يفتح AgentHost الصفحة تلقائياً على الجهاز المكتشف
 *      (ترقيعة smali: InviteOpen) فيظهر له زر التنزيل.
 *   3) الصفحة (:8890) بزرَّين: GitHub + بث APK محلي عبر الشبكة.
 *   4) بدون وكيل مستقبِل → مشاركة/نسخ الرابط يدوياً.
 *
 * متوافق مع الواجهة القديمة التي يستدعيها OpsCenter (openSendUi)
 * ويبقى AgentHost الأصلي كما هو (مع ترقية فتح الصفحة عند الدعوة).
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
    static final int GOLD = 0xFFC9A227;

    static final int AGENT_PORT = 8873;
    static final int PAGE_PORT = InstallPage.PORT;
    static final int[] SCAN_PORTS = {8873, 8890, 80, 443, 8080, 8000, 22, 5555, 9090};

    /** آخر هدف أُرسل إليه / آخر وكيل م discovered (للتعبئة التلقائية). */
    static volatile String lastTarget = null;
    static volatile String lastAgent = null;

    private LanShare() {
    }

    // ══════════════════════════════════════════════ الواجهة العامة
    /** مدخل الشاشة — يُستدعى من OpsCenter (النقطة القديمة المحفوظة). */
    public static void openSendUi(final Activity activity) {
        open(activity);
    }

    /** زر اختياري في أي حاوية. */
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

    // ══════════════════════════════════════════════ الشاشة الرئيسية
    public static void open(final Activity activity) {
        boolean pageOk = InstallPage.start(activity);

        LinearLayout col = new LinearLayout(activity);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setBackgroundColor(BG);
        col.addView(HackSuite.header(activity, "📤", "إرسال عبر الشبكة · LanShare", CYAN));

        final TextView status = new TextView(activity);
        status.setTextColor(SUB);
        status.setTextSize(11f);
        status.setTypeface(Typeface.MONOSPACE);
        status.setPadding(dp(activity, 16), dp(activity, 4), dp(activity, 16), dp(activity, 4));
        status.setText("● جاهز — اكتشف الأجهزة ثم اختر جهازاً لإرسال صفحة التنزيل");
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

        String myIp = selfIp();
        StringBuilder banner = new StringBuilder();
        banner.append("╔═══════════════════════════════════════╗\n");
        banner.append("║   LAN SHARE — إرسال عبر شبكة الراوتر  ║\n");
        banner.append("╚═══════════════════════════════════════╝\n");
        banner.append("  صفحة التثبيت :8890 → ")
                .append(pageOk ? "✓ تعمل" : "✗ مشغولة").append('\n');
        banner.append("  رابط صفحتي: ").append(lanBase()).append('\n');
        banner.append("  ─────────────────────────────────\n");
        banner.append("  على الطرف الآخر (للاستقبال):\n");
        banner.append("  · يفتح «وضع الوكيل» من OpsCenter\n");
        banner.append("    ليشغّل :8873 ثم تُفتح صفحته\n");
        banner.append("    تلقائياً عند وصول الدعوة\n");
        banner.append("  · أو شارك الرابط يدوياً\n");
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
                        String url = lanBase();
                        if (selfIp() == null || selfIp().startsWith("0.0.0.0")) {
                            HackSuite.post(activity, out, "[!] لا يوجد اتصال شبكة.\n");
                            return;
                        }
                        copy(activity, url);
                        HackSuite.post(activity, out, "  📋 نُسخ: " + url + "\n");
                    }
                }));
        grid.addView(HackSuite.tool(activity, "⏹ إيقاف صفحة التثبيت (8890)", 0xFFE63946,
                new Runnable() {
                    @Override public void run() {
                        InstallPage.stop();
                        HackSuite.post(activity, status,
                                "■ أُوقفت صفحة التثبيت — أعد فتح الشاشة لتشغيلها");
                        HackSuite.post(activity, out, "  ■ أُوقف الخادم (8890)\n");
                    }
                }));

        col.addView(grid);

        new AlertDialog.Builder(activity)
                .setView(col)
                .setNegativeButton("إغلاق", null)
                .show();
    }

    // ══════════════════════════════════════════════ المسح
    static void runScan(final Activity a, final TextView status, final TextView out) {
        final String my = selfIp();
        if (my == null || my.startsWith("0.0.0.0")) {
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
                    boolean isAgent = ports.contains(AGENT_PORT);
                    if (isAgent) {
                        tag = "  ★ NetOps — وكيل جاهز لاستقبال الدعوة";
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
                    sb.append("  (لا أجهزة — افتح وضع الوكيل على الطرف الآخر)\n");
                }
                sb.append("  ── ").append(hosts.size()).append(" جهاز /254 في ")
                        .append(ms).append(" ms · وكيل: ")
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

    // ══════════════════════════════════════════════ الإرسال
    static void askSend(final Activity a, final TextView status, final TextView out) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 16), dp(a, 8), dp(a, 16), dp(a, 8));
        col.addView(HackSuite.header(a, "📤", "إرسال صفحة التنزيل", GREEN));

        TextView hint = new TextView(a);
        hint.setText("IP الجهاز المكتشف — عند تشغيل وضع الوكيل عليه تُفتح صفحته تلقائياً");
        hint.setTextSize(11.5f);
        hint.setTextColor(SUB);
        hint.setPadding(0, dp(a, 6), 0, dp(a, 6));
        col.addView(hint);

        final EditText input = new EditText(a);
        String pre = lastAgent != null ? lastAgent
                : (lastTarget != null ? lastTarget : "192.168.1.1");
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
        if (selfIp() == null || selfIp().startsWith("0.0.0.0")) {
            HackSuite.post(a, out, "[!] لا يوجد اتصال شبكة.\n");
            return;
        }
        if (!InstallPage.isRunning()) InstallPage.start(a);
        HackSuite.post(a, status, "… يرسل الدعوة إلى " + targetIp);
        HackSuite.post(a, out, "\n── SEND → " + targetIp + "\n");
        new Thread(new Runnable() {
            @Override public void run() {
                String resp = null;
                try {
                    resp = sendInvite(targetIp);
                } catch (Throwable t) {
                    resp = null;
                }
                final boolean ok = resp != null
                        && (resp.contains("\"ok\":true") || resp.contains("\"ok\": true"));
                final String code = resp != null ? parseJsonStr(resp, "code") : "";
                if (ok) {
                    HackSuite.post(a, out,
                            "  ✓ وصلت الدعوة — فُتحت صفحة التنزيل على " + targetIp + "\n"
                            + (code.isEmpty() ? "" : "  رمز الاقتران: " + code + "\n")
                            + "  الصفحة: " + lanBase() + "\n");
                    HackSuite.post(a, status,
                            "✓ أُرسل — زر التنزيل ظاهر على " + targetIp);
                } else {
                    HackSuite.post(a, out,
                            "  ! لا وكيل مستقبِل على " + targetIp + ":" + AGENT_PORT
                                    + " (شغّل وضع الوكيل على الطرف الآخر)\n"
                                    + "  → شارك الرابط يدوياً أو انسخه\n"
                                    + "  الرابط: " + lanBase() + "\n");
                    HackSuite.post(a, status,
                            "⚠ لا مستقبِل — استخدم مشاركة/نسخ الرابط");
                }
                a.runOnUiThread(new Runnable() {
                    @Override public void run() {
                        shareDialog(a, lanBase(), ok, targetIp);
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
                        : "لم يُعثر على وكيل مستقبِل — أرسل الرابط ليظهر له زر التنزيل."))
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

    // ══════════════════════════════════════════════ توافق الواجهة القديمة
    /** يكتشف أجهزة الوكيل (:8873) على الشبكة — تُستخدم من OpsCenter. */
    public static List discoverAgents() {
        List<String> out = new ArrayList<String>();
        String my = selfIp();
        if (my == null || my.startsWith("0.0.0.0")) return out;
        final String subnet = my.substring(0, my.lastIndexOf('.') + 1);
        int selfLast = 0;
        try {
            selfLast = Integer.parseInt(my.substring(my.lastIndexOf('.') + 1));
        } catch (NumberFormatException ignored) {
        }
        final int me = selfLast;
        ExecutorService pool = Executors.newFixedThreadPool(128);
        List<Future<?>> fs = new ArrayList<Future<?>>();
        final List<String> hits = Collections.synchronizedList(new ArrayList<String>());
        for (int i = 1; i <= 254; i++) {
            if (i == me) continue;
            final String host = subnet + i;
            fs.add(pool.submit(new Runnable() {
                @Override public void run() {
                    Socket s = new Socket();
                    try {
                        s.connect(new InetSocketAddress(host, AGENT_PORT), 300);
                        hits.add(host);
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
        HackSuite.await(fs);
        pool.shutdown();
        try { pool.awaitTermination(20, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
        Collections.sort(hits);
        return hits;
    }

    /** قائمة اختيار من الوكلاء المكتشفين → إرسال فوري. */
    static void showAgentList(final Activity a, List agents, final TextView log) {
        final List<String> list = new ArrayList<String>();
        if (agents != null) {
            for (Object o : agents) {
                if (o != null) list.add(String.valueOf(o));
            }
        }
        if (list.isEmpty()) {
            if (log != null) HackSuite.post(a, log, "  (لا وكلاء NetOps على الشبكة)\n");
            return;
        }
        final String[] items = list.toArray(new String[0]);
        new AlertDialog.Builder(a)
                .setTitle("أجهزة NetOps المكتشفة")
                .setItems(items, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        final String ip = items[which];
                        new Thread(new Runnable() {
                            @Override public void run() {
                                String r = null;
                                try { r = sendInvite(ip); } catch (Throwable ignored) {}
                                final boolean ok = r != null
                                        && (r.contains("\"ok\":true") || r.contains("\"ok\": true"));
                                final String code = r != null ? parseJsonStr(r, "code") : "";
                                if (log != null) {
                                    HackSuite.post(a, log,
                                            (ok ? "  ✓ دُعي " + ip
                                                    + (code.isEmpty() ? "" : " · code " + code)
                                                    : "  ✗ فشل الدعوة " + ip) + "\n");
                                }
                            }
                        }, "lanshare-invite").start();
                    }
                })
                .setNegativeButton("إغلاق", null)
                .show();
    }

    /** يرسل دعوة إلى الوكيل: الصفحة التي تُفتح تلقائياً على الجهاز المكتشف. */
    public static String sendInvite(String ip) throws Exception {
        String url = "http://" + ip + ":" + AGENT_PORT
                + "/api/invite?from=" + URLEncoder.encode(lanBase(), "UTF-8");
        return httpGet(url, 8000);
    }

    /** يشغّل صفحة التثبيت (:8890) ويسجّل الرابط — يُستخدم من OpsCenter. */
    static void startSharePage(Activity a, TextView log) {
        boolean ok = InstallPage.start(a != null ? a : NetOpsApp.context());
        if (log != null) {
            HackSuite.post(a, log, ok
                    ? "  ✓ صفحة التثبيت تعمل: " + lanBase() + "\n"
                    : "  ✗ تعذّر تشغيل الصفحة (المنفذ مشغول)\n");
        }
    }

    /** حلقة متوافقة — تضمن أن صفحة التثبيت تعمل (خادم InstallPage المستقل). */
    static void shareLoop() {
        try {
            InstallPage.start(NetOpsApp.context());
        } catch (Throwable ignored) {
        }
    }

    /** HTML الصفحة — زرَّا تنزيل (GitHub + بث محلي). */
    static String installHtml() {
        return InstallPage.html();
    }

    /** أساس رابط الصفحة: http://&lt;ip&gt;:8890/ */
    static String lanBase() {
        return "http://" + selfIp() + ":" + PAGE_PORT + "/";
    }

    /** عنوان IPv4 لهذا الجهاز (بدون loopback) — مع رجوع 0.0.0.0. */
    static String selfIp() {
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
        return "0.0.0.0";
    }

    /** GET يُرجع جسم الاستجابة فقط (سلوك مطابق للنسخة القديمة). */
    static String httpGet(String url, int timeout) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(timeout);
        c.setReadTimeout(timeout);
        c.setRequestMethod("GET");
        int code = c.getResponseCode();
        InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
        String body = "";
        if (in != null) {
            try {
                ByteArrayOutputStream bo = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
                body = new String(bo.toByteArray(), "UTF-8");
            } finally {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
        c.disconnect();
        return body;
    }

    /** استخراج قيمة نصية من JSON بأسلوب indexOf المطابق للقديم. */
    static String parseJsonStr(String json, String key) {
        if (json == null || key == null) return "";
        try {
            String k = "\"" + key + "\"";
            int i = json.indexOf(k);
            if (i < 0) return "";
            i = json.indexOf('"', i + k.length());
            if (i < 0) return "";
            int j = json.indexOf('"', i + 1);
            if (j < 0) return "";
            return json.substring(i + 1, j);
        } catch (Throwable t) {
            return "";
        }
    }

    /** كتابة استجابة HTTP على مقبس (سلوك مطابق للقديم). */
    static void OutputStream2(Socket s, String header, byte[] body) {
        try {
            OutputStream os = s.getOutputStream();
            os.write(header.getBytes("UTF-8"));
            if (body != null) os.write(body);
            os.flush();
        } catch (Throwable ignored) {
        }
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

    // ══════════════════════════════════════════════ أدوات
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

    static int dp(Context c, int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                c.getResources().getDisplayMetrics());
    }
}
