package com.ownkit.netops;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiManager;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * HackSuite — full recon pack for NetOps.
 * TCP full-range scan · service fingerprint · CVE (NVD) · web tech fingerprint ·
 * sensitive paths · TLS posture · exposure · default-credential audit · WiFi posture.
 * Read-only / detect-only. No exploitation payloads.
 */
public final class HackSuite {

    static final int BG = 0xFF050506;
    static final int PANEL = 0xFF0E0E12;
    static final int TEXT = 0xFFECECF1;
    static final int SUB = 0xFF8A8A96;
    static final int OUT = 0xFF39FF14;
    static final int GREEN = 0xFF39FF14;
    static final int AMBER = 0xFFF5A623;
    static final int RED = 0xFFE63946;
    static final int ACCENT = 0xFFC9A227;
    static final int LINE = 0xFF2A2A33;
    static final int BOX = 0xFF030304;
    static final int TAG_KEEP = 0x7F0B0001;

    private HackSuite() {
    }

    // ------------------------------------------------------------------ ui
    public static Button inject(final Activity activity, LinearLayout root, int color, int marginDp) {
        try {
            Button b = new Button(activity);
            b.setText("🧰 حزمة الاستطلاع الكامل");
            b.setAllCaps(false);
            b.setTextColor(0xFF050506);
            b.setTextSize(13f);
            GradientDrawable g = new GradientDrawable();
            g.setCornerRadius(18f);
            g.setColor(color == 0 ? 0xFFC9A227 : color);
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
        LinearLayout col = new LinearLayout(activity);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setBackgroundColor(BG);
        col.addView(header(activity, "🧰", "حزمة الاستطلاع الكامل", ACCENT));

        final TextView status = new TextView(activity);
        status.setTextColor(SUB);
        status.setTextSize(11f);
        status.setPadding(dp(activity, 16), dp(activity, 4), dp(activity, 16), dp(activity, 4));
        status.setText("اختر أداة — كل الفحوصات قراءة فقط على شبكتك.");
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

        ScrollView scroll = new ScrollView(activity);
        scroll.addView(out);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(-1, 0, 1f);
        slp.setMargins(dp(activity, 12), dp(activity, 4), dp(activity, 12), dp(activity, 8));
        scroll.setLayoutParams(slp);
        col.addView(scroll);

        LinearLayout grid = new LinearLayout(activity);
        grid.setOrientation(LinearLayout.VERTICAL);
        grid.setPadding(dp(activity, 12), 0, dp(activity, 12), dp(activity, 12));

        grid.addView(tool(activity, "🔍 ماسح كل المنافذ (1–65535)", ACCENT, new Runnable() {
            @Override public void run() {
                askTarget(activity, "فحص منافذ كامل", status, out,
                        "fullscan");
            }
        }));
        grid.addView(tool(activity, "🧬 بصمة الخدمات + نسخ", GREEN, new Runnable() {
            @Override public void run() {
                askTarget(activity, "بصمة الخدمات", status, out, "fingerprint");
            }
        }));
        grid.addView(tool(activity, "🛡 ربط الثغرات CVE (NVD)", AMBER, new Runnable() {
            @Override public void run() {
                askProduct(activity, status, out);
            }
        }));
        grid.addView(tool(activity, "🌐 بصمة تقنيات الويب", 0xFF4FC3F7, new Runnable() {
            @Override public void run() {
                askTarget(activity, "بصمة الويب", status, out, "webtech");
            }
        }));
        grid.addView(tool(activity, "📂 مسارات حساسة موسّعة", RED, new Runnable() {
            @Override public void run() {
                askTarget(activity, "مسارات حساسة", status, out, "paths");
            }
        }));
        grid.addView(tool(activity, "🔐 تدقيق TLS/شهادات", 0xFF81C784, new Runnable() {
            @Override public void run() {
                askTarget(activity, "تدقيق TLS", status, out, "tls");
            }
        }));
        grid.addView(tool(activity, "⚠️ كشف الخدمات المكشوفة", AMBER, new Runnable() {
            @Override public void run() {
                askTarget(activity, "كشف الانكشاف", status, out, "exposure");
            }
        }));
        grid.addView(tool(activity, "🔑 فحص بيانات افتراضية", RED, new Runnable() {
            @Override public void run() {
                askTarget(activity, "بيانات افتراضية", status, out, "defcreds");
            }
        }));
        grid.addView(tool(activity, "📡 تدقيق أمان WiFi", 0xFF4DD0E1, new Runnable() {
            @Override public void run() {
                runTool(activity, "wifiaudit", "", status, out);
            }
        }));
        grid.addView(tool(activity, "📤 إرسال عبر الشبكة (LanShare)", 0xFF4FC3F7, new Runnable() {
            @Override public void run() {
                LanShare.open(activity);
            }
        }));
        grid.addView(tool(activity, "⚡ تشغيل كل الفحوصات", ACCENT, new Runnable() {
            @Override public void run() {
                askTarget(activity, "الحزمة الكاملة", status, out, "allsuite");
            }
        }));

        col.addView(grid);

        new AlertDialog.Builder(activity)
                .setView(col)
                .setNegativeButton("إغلاق", null)
                .show();
    }

    static Button tool(Activity a, String label, int color, final Runnable r) {
        Button b = new Button(a);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(0xFF050506);
        b.setTextSize(12.5f);
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(a, 12));
        g.setColor(PANEL);
        g.setStroke(dp(a, 2), color);
        b.setBackground(g);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(a, 5);
        b.setLayoutParams(lp);
        b.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                r.run();
            }
        });
        return b;
    }

    static LinearLayout header(Activity a, String icon, String title, int accent) {
        LinearLayout box = new LinearLayout(a);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(a, 16), dp(a, 12), dp(a, 16), dp(a, 6));
        TextView t = new TextView(a);
        t.setText(icon + "  " + title);
        t.setTextSize(16f);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(TEXT);
        box.addView(t);
        View line = new View(a);
        GradientDrawable g = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT, new int[]{accent, 0x00888888});
        g.setCornerRadius(dp(a, 2));
        line.setBackground(g);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(a, 2));
        lp.topMargin = dp(a, 8);
        line.setLayoutParams(lp);
        box.addView(line);
        return box;
    }

    static void askTarget(final Activity a, final String toolName,
                          final TextView status, final TextView out, final String mode) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 16), dp(a, 8), dp(a, 16), dp(a, 8));
        col.addView(header(a, "🎯", toolName, ACCENT));
        final EditText input = new EditText(a);
        input.setHint("IP أو مضيف (مثال 192.168.1.10)");
        input.setText(defaultTarget());
        input.setSingleLine(true);
        input.setTextColor(TEXT);
        input.setHintTextColor(SUB);
        col.addView(input);
        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("ابدأ", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        String t = input.getText().toString().trim();
                        if (!t.isEmpty()) {
                            runTool(a, mode, t, status, out);
                        }
                    }
                })
                .setNegativeButton("إلغاء", null)
                .show();
    }

    static void askProduct(final Activity a, final TextView status, final TextView out) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 16), dp(a, 8), dp(a, 16), dp(a, 8));
        col.addView(header(a, "🛡", "بحث ثغرات NVD", AMBER));
        final EditText prod = new EditText(a);
        prod.setHint("المنتج (apache http server / openssh / lighttpd…)");
        prod.setSingleLine(true);
        prod.setTextColor(TEXT);
        prod.setHintTextColor(SUB);
        col.addView(prod);
        final EditText ver = new EditText(a);
        ver.setHint("النسخة (2.4.49 / 8.2p1 …) — اختياري");
        ver.setSingleLine(true);
        ver.setTextColor(TEXT);
        ver.setHintTextColor(SUB);
        col.addView(ver);
        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("ابحث", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        String p = prod.getText().toString().trim();
                        String v = ver.getText().toString().trim();
                        if (!p.isEmpty()) {
                            new Thread(new Runnable() {
                                @Override public void run() {
                                    final String r = cveSearch(p, v);
                                    post(a, out, r);
                                }
                            }, "hs-cve").start();
                            post(a, status, "… يبحث في NVD عن: " + p + " " + v);
                        }
                    }
                })
                .setNegativeButton("إلغاء", null)
                .show();
    }

    static String defaultTarget() {
        try {
            java.net.Socket s = new java.net.Socket();
            s.connect(new InetSocketAddress("8.8.8.8", 53), 400);
            String ip = s.getLocalAddress().getHostAddress();
            s.close();
            if (ip != null && ip.contains(".")) {
                int i = ip.lastIndexOf('.');
                return i > 0 ? ip.substring(0, i) + ".1" : ip;
            }
        } catch (Throwable ignored) {
        }
        return "192.168.1.1";
    }

    static int dp(Context c, int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                c.getResources().getDisplayMetrics());
    }

    // ------------------------------------------------------------- dispatch
    static void runTool(final Activity a, final String mode, final String target,
                        final TextView status, final TextView out) {
        post(a, out, "\n══ " + mode.toUpperCase(Locale.US) + " · " + target + " ══\n");
        post(a, status, "… يعمل — لا تغلق النافذة");
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    String r;
                    if ("fullscan".equals(mode)) r = fullScan(target);
                    else if ("fingerprint".equals(mode)) r = fingerprint(target);
                    else if ("webtech".equals(mode)) r = webTech(target);
                    else if ("paths".equals(mode)) r = pathScan(target);
                    else if ("tls".equals(mode)) r = tlsAudit(target);
                    else if ("exposure".equals(mode)) r = exposureScan(target);
                    else if ("defcreds".equals(mode)) r = defaultCreds(target);
                    else if ("wifiaudit".equals(mode)) r = wifiAudit(a);
                    else if ("allsuite".equals(mode)) {
                        StringBuilder sb = new StringBuilder();
                        sb.append(fullScan(target)).append('\n');
                        sb.append(fingerprint(target)).append('\n');
                        sb.append(webTech(target)).append('\n');
                        sb.append(pathScan(target)).append('\n');
                        sb.append(tlsAudit(target)).append('\n');
                        sb.append(exposureScan(target)).append('\n');
                        sb.append(defaultCreds(target));
                        r = sb.toString();
                    } else r = "? tool unknown";
                    post(a, out, r + "\n");
                    post(a, status, "✓ انتهى " + mode);
                } catch (Throwable t) {
                    post(a, out, "\n[!] " + t + "\n");
                    post(a, status, "✗ خطأ: " + t.getClass().getSimpleName());
                }
            }
        }, "hs-" + mode).start();
    }

    static void post(final Activity a, final TextView tv, final String s) {
        a.runOnUiThread(new Runnable() {
            @Override public void run() {
                tv.append(s);
            }
        });
    }

    // ---------------------------------------------------------- 1 full scan
    static final int[] TOP_PORTS = {
            21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445,
            465, 512, 513, 514, 587, 631, 636, 993, 995, 1080, 1433, 1521, 1723,
            1883, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2181, 2375, 2376,
            3000, 3306, 3389, 4369, 4443, 4444, 5000, 5432, 5555, 5601, 5672,
            5900, 5984, 6379, 6443, 6666, 7001, 7002, 7474, 8000, 8001, 8008,
            8009, 8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089,
            8090, 8161, 8443, 8500, 8530, 8531, 8834, 8888, 9000, 9001, 9042,
            9090, 9091, 9092, 9100, 9200, 9300, 9418, 9443, 9999, 10000,
            11211, 15672, 27017, 27018, 28017, 50000, 50070
    };

    static String fullScan(String host) {
        final String ip = resolve(host);
        if (ip == null) return "[!] تعذّر حل العنوان: " + host;
        StringBuilder open = new StringBuilder();
        final AtomicInteger done = new AtomicInteger();
        final List<Integer> hits = Collections.synchronizedList(new ArrayList<Integer>());
        ExecutorService pool = Executors.newFixedThreadPool(128);
        List<Future<?>> fs = new ArrayList<Future<?>>();
        // phase 1 — top ports fast
        for (final int p : TOP_PORTS) {
            fs.add(pool.submit(new Runnable() {
                @Override public void run() {
                    if (connect(ip, p, 400)) hits.add(p);
                    done.incrementAndGet();
                }
            }));
        }
        await(fs);
        fs.clear();
        // phase 2 — full range
        for (int p = 1; p <= 65535; p++) {
            final int port = p;
            if (TOP_PORTS.length > 0 && isTop(port)) continue;
            fs.add(pool.submit(new Runnable() {
                @Override public void run() {
                    if (connect(ip, port, 250)) hits.add(port);
                }
            }));
            if (fs.size() >= 4000) {
                await(fs);
                fs.clear();
            }
        }
        await(fs);
        pool.shutdown();
        try { pool.awaitTermination(5, TimeUnit.MINUTES); } catch (InterruptedException ignored) {}

        Collections.sort(hits);
        open.append("[FULLSCAN] ").append(host).append(" (").append(ip).append(")\n");
        open.append("منافذ مفتوحة: ").append(hits.size()).append(" / 65535\n");
        for (int p : hits) {
            open.append("  ✓ ").append(p).append("/").append(label(p)).append('\n');
        }
        if (hits.isEmpty()) open.append("  (لا استجابة — جدار حماية أو هدف خاطئ)\n");
        return open.toString();
    }

    static boolean isTop(int p) {
        for (int t : TOP_PORTS) if (t == p) return true;
        return false;
    }

    static void await(List<Future<?>> fs) {
        for (Future<?> f : fs) {
            try { f.get(30, TimeUnit.SECONDS); } catch (Exception ignored) {}
        }
    }

    static boolean connect(String ip, int port, int timeoutMs) {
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

    static String label(int p) {
        switch (p) {
            case 21: return "FTP";
            case 22: return "SSH";
            case 23: return "Telnet";
            case 25: return "SMTP";
            case 53: return "DNS";
            case 80: return "HTTP";
            case 110: return "POP3";
            case 135: return "MSRPC";
            case 139: return "NetBIOS";
            case 143: return "IMAP";
            case 443: return "HTTPS";
            case 445: return "SMB";
            case 554: return "RTSP";
            case 631: return "IPP/CUPS";
            case 993: return "IMAPS";
            case 995: return "POP3S";
            case 1433: return "MSSQL";
            case 1521: return "Oracle";
            case 1883: return "MQTT";
            case 2049: return "NFS";
            case 3306: return "MySQL";
            case 3389: return "RDP";
            case 5000: return "HTTP-alt";
            case 5432: return "PostgreSQL";
            case 5900: return "VNC";
            case 6379: return "Redis";
            case 8080: return "HTTP-proxy";
            case 8443: return "HTTPS-alt";
            case 8888: return "HTTP-alt";
            case 9090: return "HTTP-alt";
            case 9100: return "Printer";
            case 9200: return "Elasticsearch";
            case 11211: return "Memcached";
            case 27017: return "MongoDB";
            default: return "TCP";
        }
    }

    static String resolve(String host) {
        try {
            return java.net.InetAddress.getByName(host).getHostAddress();
        } catch (Throwable t) {
            return null;
        }
    }

    // ------------------------------------------------------- 2 fingerprint
    static String fingerprint(String host) {
        String ip = resolve(host);
        if (ip == null) return "[!] حل فاشل: " + host;
        StringBuilder sb = new StringBuilder("[FINGERPRINT] ").append(host).append('\n');
        List<Integer> ports = quickOpen(ip, 2000);
        if (ports.isEmpty()) {
            // still try classics even if slow
            ports = quickOpen(ip, 600);
        }
        for (int p : ports) {
            String banner = grabBanner(ip, p);
            String viaHttp = null;
            if (isHttpPort(p)) {
                viaHttp = httpServerHeader(ip, p, p == 443 || p == 8443);
            }
            String name = viaHttp != null ? viaHttp
                    : (banner != null ? firstLine(banner) : label(p));
            sb.append("  ").append(p).append("/").append(label(p))
                    .append(" → ").append(clip(name, 120)).append('\n');
        }
        if (ports.isEmpty()) sb.append("  (لا منافذ مفتوحة في القائمة السريعة)\n");
        return sb.toString();
    }

    static List<Integer> quickOpen(final String ip, int timeout) {
        final List<Integer> out = Collections.synchronizedList(new ArrayList<Integer>());
        ExecutorService pool = Executors.newFixedThreadPool(64);
        List<Future<?>> fs = new ArrayList<Future<?>>();
        for (final int p : TOP_PORTS) {
            fs.add(pool.submit(new Runnable() {
                @Override public void run() {
                    if (connect(ip, p, timeout)) out.add(p);
                }
            }));
        }
        await(fs);
        pool.shutdown();
        Collections.sort(out);
        return out;
    }

    static String grabBanner(String ip, int port) {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress(ip, port), 1200);
            s.setSoTimeout(1200);
            // protocols that talk first
            if (port == 21 || port == 22 || port == 23 || port == 25 || port == 110
                    || port == 143 || port == 554 || port == 6379) {
                // wait for banner
            } else {
                // poke
                try {
                    if (port == 80 || isHttpPort(port)) {
                        s.getOutputStream().write(
                                ("GET / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n")
                                        .getBytes(Charset.forName("UTF-8")));
                    } else {
                        s.getOutputStream().write('\n');
                    }
                    s.getOutputStream().flush();
                } catch (Throwable ignored) {}
            }
            InputStream in = s.getInputStream();
            byte[] buf = new byte[512];
            int n = in.read(buf);
            if (n <= 0) return null;
            return new String(buf, 0, n, Charset.forName("ISO-8859-1"));
        } catch (Throwable t) {
            return null;
        } finally {
            try { s.close(); } catch (Throwable ignored) {}
        }
    }

    static boolean isHttpPort(int p) {
        return p == 80 || p == 81 || p == 8000 || p == 8001 || p == 8080 || p == 8081
                || p == 8088 || p == 8888 || p == 9000 || p == 9090 || p == 3000
                || p == 5000 || p == 8443 || p == 443 || p == 8530;
    }

    static String firstLine(String s) {
        if (s == null) return "";
        int i = s.indexOf('\n');
        return i > 0 ? s.substring(0, i).trim() : s.trim();
    }

    static String clip(String s, int n) {
        if (s == null) return "";
        s = s.replace('\r', ' ').replace('\n', ' ').trim();
        return s.length() > n ? s.substring(0, n) + "…" : s;
    }

    // --------------------------------------------------------------- 3 CVE
    static String cveSearch(String product, String version) {
        try {
            String q = "cve:" + product.replace(" ", "%20");
            // NVD API 2.0 keyword search
            String url = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch="
                    + java.net.URLEncoder.encode(product, "UTF-8")
                    + "&resultsPerPage=8";
            if (version != null && !version.isEmpty()) {
                url += "&keywordExactMatch";
            }
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(12000);
            c.setReadTimeout(15000);
            c.setRequestProperty("User-Agent", "NetOps-HackSuite/1.0");
            c.setRequestProperty("Accept", "application/json");
            int code = c.getResponseCode();
            if (code != 200) {
                return "[CVE] NVD HTTP " + code + " — جرّب لاحقاً أو استخدم النقر من نتائج البصمة.";
            }
            String body = readAll(c.getInputStream(), 2_000_000);
            JSONObject root = new JSONObject(body);
            int total = root.optInt("totalResults", 0);
            JSONArray vulns = root.optJSONArray("vulnerabilities");
            StringBuilder sb = new StringBuilder("[CVE] ").append(product)
                    .append(version.isEmpty() ? "" : " " + version)
                    .append(" — ").append(total).append(" نتيجة\n");
            if (vulns == null || vulns.length() == 0) {
                sb.append("  لا ثغرات مطابقة في NVD.\n");
                return sb.toString();
            }
            for (int i = 0; i < vulns.length(); i++) {
                JSONObject cve = vulns.getJSONObject(i).optJSONObject("cve");
                if (cve == null) continue;
                String id = cve.optString("id", "?");
                String status = cve.optString("vulnStatus", "");
                String desc = "";
                JSONArray descs = cve.optJSONArray("descriptions");
                if (descs != null) {
                    for (int j = 0; j < descs.length(); j++) {
                        JSONObject d = descs.getJSONObject(j);
                        if ("en".equals(d.optString("lang"))) {
                            desc = clip(d.optString("value", ""), 220);
                            break;
                        }
                    }
                }
                String score = metric(cve.optJSONObject("metrics"));
                sb.append("  • ").append(id).append("  ").append(score);
                if (!status.isEmpty()) sb.append("  [").append(status).append(']');
                sb.append('\n').append("    ").append(desc).append('\n');
            }
            return sb.toString();
        } catch (Throwable t) {
            return "[CVE] خطأ: " + t;
        }
    }

    static String metric(JSONObject metrics) {
        if (metrics == null) return "CVSS ?";
        String[] keys = {"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"};
        for (String k : keys) {
            JSONArray arr = metrics.optJSONArray(k);
            if (arr == null || arr.length() == 0) continue;
            for (int i = 0; i < arr.length(); i++) {
                JSONObject m = arr.optJSONObject(i);
                if (m == null) continue;
                if (!"Primary".equals(m.optString("type")) && i > 0) continue;
                JSONObject d = m.optJSONObject("cvssData");
                if (d != null && d.has("baseScore")) {
                    return "CVSS " + d.optString("version", "?") + "/" + d.optString("baseScore");
                }
            }
        }
        return "CVSS ?";
    }

    // ------------------------------------------------------------ 4 webtech
    static String webTech(String host) {
        String ip = resolve(host);
        if (ip == null) return "[!] حل فاشل: " + host;
        StringBuilder sb = new StringBuilder("[WEBTECH] ").append(host).append('\n');
        boolean any = false;
        int[] ports = {80, 8080, 8000, 8443, 443, 8888, 8081, 5000, 3000, 9090};
        for (int p : ports) {
            if (!connect(ip, p, 700)) continue;
            boolean https = (p == 443 || p == 8443);
            String[] hdr = httpHeaders(ip, p, "/", https);
            if (hdr == null) continue;
            any = true;
            sb.append("  :").append(p).append(https ? " (TLS)" : "").append('\n');
            String server = header(hdr, "server");
            String powered = header(hdr, "x-powered-by");
            String via = header(hdr, "via");
            String gen = header(hdr, "x-generator");
            if (server != null) sb.append("    Server     : ").append(clip(server, 100)).append('\n');
            if (powered != null) sb.append("    Powered-By : ").append(clip(powered, 100)).append('\n');
            if (via != null) sb.append("    Via        : ").append(clip(via, 100)).append('\n');
            if (gen != null) sb.append("    Generator  : ").append(clip(gen, 100)).append('\n');
            String poweredBy = (server == null ? "" : server) + " " + (powered == null ? "" : powered);
            String tech = detectTech(poweredBy);
            if (tech != null) sb.append("    تقنيات     : ").append(tech).append('\n');
            // security headers
            String[] need = {"strict-transport-security", "content-security-policy",
                    "x-frame-options", "x-content-type-options", "referrer-policy"};
            StringBuilder missing = new StringBuilder();
            for (String n : need) if (header(hdr, n) == null) missing.append(n).append(' ');
            if (missing.length() > 0) {
                sb.append("    ترويسات ناقصة: ").append(missing.toString().trim()).append('\n');
            }
            // body fingerprints
            String body = httpBody(ip, p, "/", https, 60000);
            if (body != null) {
                String fp = bodyFingerprints(body);
                if (fp != null) sb.append("    Body       : ").append(fp).append('\n');
            }
        }
        if (!any) sb.append("  لا خادم ويب يجيب على المنافذ الشائعة.\n");
        return sb.toString();
    }

    static String detectTech(String s) {
        if (s == null) return null;
        String l = s.toLowerCase(Locale.US);
        List<String> t = new ArrayList<String>();
        if (l.contains("apache")) t.add("Apache");
        if (l.contains("nginx")) t.add("nginx");
        if (l.contains("microsoft-iis")) t.add("IIS");
        if (l.contains("lighttpd")) t.add("lighttpd");
        if (l.contains("tomcat")) t.add("Tomcat");
        if (l.contains("gunicorn")) t.add("gunicorn");
        if (l.contains("uvicorn")) t.add("uvicorn");
        if (l.contains("werkzeug") || l.contains("flask")) t.add("Flask");
        if (l.contains("express")) t.add("Express");
        if (l.contains("php")) t.add("PHP");
        if (l.contains("asp.net")) t.add("ASP.NET");
        if (l.contains("openresty")) t.add("OpenResty");
        if (l.contains("caddy")) t.add("Caddy");
        if (l.contains("jetty")) t.add("Jetty");
        if (l.contains("node")) t.add("Node.js");
        if (l.contains("cloudflare")) t.add("Cloudflare");
        return t.isEmpty() ? null : TextUtils.join(" · ", t);
    }

    static String bodyFingerprints(String body) {
        String l = body.toLowerCase(Locale.US);
        List<String> t = new ArrayList<String>();
        if (l.contains("wp-content") || l.contains("wordpress")) t.add("WordPress");
        if (l.contains("__next_f") || l.contains("__next")) t.add("Next.js");
        if (l.contains("nuxt")) t.add("Nuxt");
        if (l.contains("drupal")) t.add("Drupal");
        if (l.contains("joomla")) t.add("Joomla");
        if (l.contains("laravel")) t.add("Laravel");
        if (l.contains("django")) t.add("Django");
        if (l.contains("react")) t.add("React");
        if (l.contains("vue")) t.add("Vue");
        if (l.contains("angular")) t.add("Angular");
        if (l.contains("phpmyadmin")) t.add("phpMyAdmin");
        if (l.contains("grafana")) t.add("Grafana");
        if (l.contains("kibana")) t.add("Kibana");
        if (l.contains("webmin")) t.add("Webmin");
        if (l.contains("synology")) t.add("Synology");
        if (l.contains("openwrt") || l.contains("luci")) t.add("OpenWrt/LuCI");
        return t.isEmpty() ? null : TextUtils.join(" · ", t);
    }

    static String header(String[] hdrs, String name) {
        for (String h : hdrs) {
            int i = h.indexOf(':');
            if (i < 0) continue;
            if (h.substring(0, i).trim().equalsIgnoreCase(name)) {
                return h.substring(i + 1).trim();
            }
        }
        return null;
    }

    static String httpServerHeader(String ip, int port, boolean https) {
        String[] h = httpHeaders(ip, port, "/", https);
        return h == null ? null : header(h, "server");
    }

    static String[] httpHeaders(String ip, int port, String path, boolean https) {
        try {
            HttpURLConnection c = openHttp(ip, port, path, https);
            c.setConnectTimeout(2000);
            c.setReadTimeout(3000);
            c.setRequestMethod("GET");
            c.setInstanceFollowRedirects(false);
            int code = c.getResponseCode();
            List<String> out = new ArrayList<String>();
            for (java.util.Map.Entry<String, List<String>> e : c.getHeaderFields().entrySet()) {
                if (e.getKey() == null) continue;
                for (String v : e.getValue()) out.add(e.getKey() + ": " + v);
            }
            c.disconnect();
            out.add(0, "HTTP " + code);
            return out.toArray(new String[0]);
        } catch (Throwable t) {
            return null;
        }
    }

    static String httpBody(String ip, int port, String path, boolean https, int max) {
        try {
            HttpURLConnection c = openHttp(ip, port, path, https);
            c.setConnectTimeout(2000);
            c.setReadTimeout(4000);
            c.setRequestMethod("GET");
            InputStream in = c.getInputStream();
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n, total = 0;
            while ((n = in.read(buf)) > 0 && total < max) {
                bo.write(buf, 0, n);
                total += n;
            }
            c.disconnect();
            return bo.toString("UTF-8");
        } catch (Throwable t) {
            return null;
        }
    }

    static HttpURLConnection openHttp(String ip, int port, String path, boolean https)
            throws Exception {
        String scheme = https ? "https" : "http";
        URL u = new URL(scheme + "://" + ip + ":" + port + path);
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        c.setRequestProperty("User-Agent", "NetOps-HackSuite/1.0");
        // trust-all not available without custom SSLSocketFactory — keep default
        return c;
    }

    // -------------------------------------------------------------- 5 paths
    static final String[] SENSITIVE = {
            "/.git/HEAD", "/.git/config", "/.env", "/.env.local", "/.env.backup",
            "/.DS_Store", "/.svn/entries", "/.htaccess", "/.htpasswd",
            "/server-status", "/server-info", "/.well-known/security.txt",
            "/robots.txt", "/sitemap.xml", "/crossdomain.xml",
            "/phpmyadmin/", "/phpMyAdmin/", "/pma/", "/myadmin/",
            "/admin", "/admin/", "/administrator", "/admin/login",
            "/login", "/login.html", "/login.php", "/wp-login.php",
            "/wp-config.php.bak", "/config.php.bak", "/configuration.php",
            "/backup.sql", "/dump.sql", "/db.sql", "/database.sql",
            "/backup.zip", "/backup.tar.gz", "/site.zip", "/www.zip",
            "/actuator", "/actuator/health", "/actuator/env",
            "/swagger-ui.html", "/swagger/", "/api-docs", "/openapi.json",
            "/graphql", "/graphiql", "/console", "/debugger",
            "/manager/html", "/host-manager/html", "/jmx-console/",
            "/solr/", "/elasticsearch/", "/_cat/indices",
            "/shell", "/shell.php", "/cmd.php", "/eval.php", "/webshell.php",
            "/phpinfo.php", "/info.php", "/test.php", "/i.php",
            "/.aws/credentials", "/.ssh/id_rsa", "/id_rsa",
            "/proc/self/environ", "/etc/passwd",
            "/remote/login", "/cgi-bin/luci", "/web/login",
            "/HNAP1/", "/setup.cgi", "/debug.cgi",
            "/api/v1/admin", "/api/admin", "/_admin/",
            "/dana-na/", "/vpn/index.html", "/remote",
            "/terminal", "/terminal/", "/_profiler",
            "/trace", "/metrics", "/health", "/status",
            "/phpmyadmin/index.php", "/adminer.php",
            "/docker-compose.yml", "/Dockerfile", "/.dockerenv",
            "/jenkins/login", "/jenkins/script",
            "/report.html", "/error_log", "/access.log", "/logs/",
            "/backup/", "/old/", "/tmp/", "/temp/",
            "/wp-admin/", "/wp-includes/",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"
    };

    static String pathScan(String host) {
        String ip = resolve(host);
        if (ip == null) return "[!] حل فاشل: " + host;
        StringBuilder sb = new StringBuilder("[PATHS] ").append(host)
                .append(" — ").append(SENSITIVE.length).append(" مسار\n");
        int[] ports = {80, 8080, 8000, 8443, 443, 8888, 8081};
        int found = 0;
        for (int p : ports) {
            if (!connect(ip, p, 600)) continue;
            boolean https = (p == 443 || p == 8443);
            sb.append("  ── :").append(p).append(" ──\n");
            for (String path : SENSITIVE) {
                int code = httpCode(ip, p, path, https);
                if (code == 200 || code == 401 || code == 403 || code == 500) {
                    String mark = code == 200 ? "★" : (code == 401 || code == 403 ? "🔒" : "⚠");
                    sb.append("    ").append(mark).append(' ').append(code)
                            .append(' ').append(path).append('\n');
                    if (code == 200) found++;
                }
            }
        }
        if (found == 0) sb.append("  لا مسار مكشوف بحالة 200.\n");
        else sb.append("  إجمالي 200 OK: ").append(found).append('\n');
        return sb.toString();
    }

    static int httpCode(String ip, int port, String path, boolean https) {
        try {
            HttpURLConnection c = openHttp(ip, port, path, https);
            c.setConnectTimeout(1200);
            c.setReadTimeout(2000);
            c.setRequestMethod("GET");
            c.setInstanceFollowRedirects(false);
            int code = c.getResponseCode();
            c.disconnect();
            return code;
        } catch (Throwable t) {
            return -1;
        }
    }

    // ---------------------------------------------------------------- 6 TLS
    static String tlsAudit(String host) {
        String ip = resolve(host);
        if (ip == null) return "[!] حل فاشل: " + host;
        StringBuilder sb = new StringBuilder("[TLS] ").append(host).append('\n');
        int[] ports = {443, 8443, 4443, 9443, 8531};
        boolean any = false;
        for (int p : ports) {
            if (!connect(ip, p, 800)) continue;
            any = true;
            try {
                javax.net.ssl.SSLSocketFactory f =
                        (javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault();
                Socket s = f.createSocket();
                s.connect(new InetSocketAddress(ip, p), 2500);
                s.setSoTimeout(3000);
                if (s instanceof javax.net.ssl.SSLSocket) {
                    javax.net.ssl.SSLSocket ss = (javax.net.ssl.SSLSocket) s;
                    ss.startHandshake();
                    javax.net.ssl.SSLSession sess = ss.getSession();
                    java.security.cert.Certificate[] certs = sess.getPeerCertificates();
                    String proto = ss.getSession().getProtocol();
                    String cipher = ss.getSession().getCipherSuite();
                    sb.append("  :").append(p).append('\n');
                    sb.append("    Protocol : ").append(proto).append('\n');
                    sb.append("    Cipher   : ").append(clip(cipher, 90)).append('\n');
                    if (certs.length > 0 && certs[0] instanceof java.security.cert.X509Certificate) {
                        java.security.cert.X509Certificate x =
                                (java.security.cert.X509Certificate) certs[0];
                        sb.append("    Subject  : ").append(clip(x.getSubjectDN().toString(), 120)).append('\n');
                        sb.append("    Issuer   : ").append(clip(x.getIssuerDN().toString(), 120)).append('\n');
                        sb.append("    Expires  : ").append(x.getNotAfter().toString()).append('\n');
                        long days = (x.getNotAfter().getTime() - System.currentTimeMillis())
                                / 86400000L;
                        if (days < 14) sb.append("    ⚠ الشهادة تنتهي خلال ").append(days).append(" يوم!\n");
                        if (days < 0) sb.append("    ✗ الشهادة منتهية!\n");
                    }
                    if (proto != null && (proto.contains("SSLv3") || proto.contains("TLSv1.0")
                            || proto.contains("TLSv1.1"))) {
                        sb.append("    ⚠ بروتوكول قديم مفعّل\n");
                    }
                    if (certs.length == 0) {
                        sb.append("    ⚠ لا شهادة peer\n");
                    }
                }
                s.close();
            } catch (Throwable t) {
                sb.append("  :").append(p).append(" → فشل المصافحة: ")
                        .append(clip(String.valueOf(t.getMessage()), 80)).append('\n');
            }
        }
        if (!any) sb.append("  لا منفذ TLS شائع مفتوح.\n");
        return sb.toString();
    }

    // ----------------------------------------------------------- 7 exposure
    static final int[] EXPOSE_PORTS = {
            21, 22, 23, 25, 110, 135, 139, 445, 512, 513, 514, 1433, 1521,
            2049, 2375, 3389, 5000, 5432, 5900, 6379, 6666, 8009, 9200,
            11211, 27017, 27018, 50070
    };

    static String exposureScan(String host) {
        String ip = resolve(host);
        if (ip == null) return "[!] حل فاشل: " + host;
        StringBuilder sb = new StringBuilder("[EXPOSURE] ").append(host).append('\n');
        int risk = 0;
        for (int p : EXPOSE_PORTS) {
            if (!connect(ip, p, 700)) continue;
            String note = exposureNote(ip, p);
            sb.append("  ⚠ ").append(p).append('/').append(label(p))
                    .append(" — ").append(note).append('\n');
            risk++;
        }
        // no-auth service probes
        if (connect(ip, 1883, 700)) {
            String r = mqttNoAuth(ip, 1883);
            sb.append("  ⚠ 1883/MQTT — ").append(r).append('\n');
            risk++;
        }
        if (connect(ip, 6379, 700)) {
            String r = redisInfo(ip, 6379);
            sb.append("  ⚠ 6379/Redis — ").append(r).append('\n');
            risk++;
        }
        if (connect(ip, 27017, 700)) {
            sb.append("  ⚠ 27017/MongoDB — منفذ مفتوح (تحقق من authRequired)\n");
            risk++;
        }
        if (connect(ip, 9200, 700)) {
            String r = esNoAuth(ip, 9200);
            sb.append("  ⚠ 9200/Elasticsearch — ").append(r).append('\n');
            risk++;
        }
        if (connect(ip, 2375, 700)) {
            sb.append("  ✗ 2375/Docker API — مكشوف بدون TLS (تحكم بالمضيف)\n");
            risk++;
        }
        if (connect(ip, 5555, 700)) {
            sb.append("  ⚠ 5555/ADB — ممكن أن يكون مفتوحاً على الشبكة\n");
            risk++;
        }
        sb.append("  ──\n  مجموع مؤشرات الانكشاف: ").append(risk).append('\n');
        if (risk == 0) sb.append("  لا خدمة خطرة ظاهرة من القائمة.\n");
        return sb.toString();
    }

    static String exposureNote(String ip, int p) {
        switch (p) {
            case 21: return "FTP — تحقق من anonymous login";
            case 23: return "Telnet — جلسة غير مشفّرة";
            case 25: return "SMTP — قد يقبل relay";
            case 110: return "POP3 — بيانات غير مشفّرة";
            case 135: return "MSRPC — سطح هجوم ويندوز";
            case 139: return "NetBIOS — تسوّل/مشاركة";
            case 445: return "SMB — تحقق من signing و guest";
            case 512: case 513: case 514: return "rexec/rlogin/rsh قديمة";
            case 1433: return "MSSQL — تحقق من auth";
            case 1521: return "Oracle — تحقق من listener";
            case 2049: return "NFS — تحقق من exports";
            case 2375: return "Docker API بلا TLS";
            case 3389: return "RDP — تحقق من NLA";
            case 5000: return "HTTP-alt — قد يكون admin";
            case 5432: return "PostgreSQL — تحقق من pg_hba";
            case 5900: return "VNC — تحقق من كلمة المرور";
            case 6379: return "Redis — غالباً بلا auth";
            case 6666: return "منفذ مشبوه";
            case 8009: return "AJP — Ghostcat محتمل";
            case 9200: return "Elasticsearch";
            case 11211: return "Memcached — UDP amplification";
            case 27017: case 27018: return "MongoDB";
            case 50070: return "Hadoop NameNode";
            default: return "خدمة مكشوفة";
        }
    }

    static String mqttNoAuth(String ip, int port) {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress(ip, port), 2000);
            s.setSoTimeout(2000);
            byte[] cid = "netops-probe".getBytes("UTF-8");
            // MQTT CONNECT, protocol level 4, clean session, no user/pass
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] var = new byte[14 + cid.length];
            // variable header
            var[0] = 0; var[1] = 4; var[2] = 'M'; var[3] = 'Q'; var[4] = 'T'; var[5] = 'T';
            var[6] = 4;   // protocol level
            var[7] = 2;   // clean session
            var[8] = 0; var[9] = 60; // keep alive
            // payload
            var[10] = (byte) (cid.length >> 8);
            var[11] = (byte) (cid.length & 0xFF);
            System.arraycopy(cid, 0, var, 12, cid.length);
            int rem = var.length;
            bo.write(0x10);
            // remaining length encoding
            do {
                int d = rem % 128;
                rem /= 128;
                if (rem > 0) d |= 0x80;
                bo.write(d);
            } while (rem > 0);
            bo.write(var);
            s.getOutputStream().write(bo.toByteArray());
            s.getOutputStream().flush();
            byte[] ack = new byte[4];
            int n = s.getInputStream().read(ack);
            if (n >= 4 && ack[0] == 0x20) {
                int rc = ack[3] & 0xFF;
                if (rc == 0) return "CONNACK=0 — بلا مصادقة، القنوات مكشوفة";
                if (rc == 4 || rc == 5) return "يطلب مصادقة (rc=" + rc + ") — سليم";
                return "CONNACK rc=" + rc;
            }
            return "بلا استجابة واضحة";
        } catch (Throwable t) {
            return "خطأ: " + t.getClass().getSimpleName();
        } finally {
            try { s.close(); } catch (Throwable ignored) {}
        }
    }

    static String redisInfo(String ip, int port) {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress(ip, port), 2000);
            s.setSoTimeout(2000);
            s.getOutputStream().write("PING\r\n".getBytes("UTF-8"));
            s.getOutputStream().flush();
            byte[] b = new byte[64];
            int n = s.getInputStream().read(b);
            if (n > 0) {
                String r = new String(b, 0, n, "UTF-8").trim();
                if (r.startsWith("+PONG")) return "PING→PONG — بلا auth";
                if (r.contains("NOAUTH") || r.contains("ERR")) return "يرفض: " + clip(r, 60);
                return clip(r, 60);
            }
            return "بلا استجابة";
        } catch (Throwable t) {
            return "خطأ: " + t.getClass().getSimpleName();
        } finally {
            try { s.close(); } catch (Throwable ignored) {}
        }
    }

    static String esNoAuth(String ip, int port) {
        try {
            HttpURLConnection c = (HttpURLConnection)
                    new URL("http://" + ip + ":" + port + "/").openConnection();
            c.setConnectTimeout(2000);
            c.setReadTimeout(3000);
            int code = c.getResponseCode();
            String body = readAll(c.getInputStream(), 8000);
            c.disconnect();
            if (code == 200 && body.contains("cluster_name")) {
                return "HTTP 200 — يعيد معلومات عن収 without auth";
            }
            return "HTTP " + code;
        } catch (Throwable t) {
            return "خطأ: " + t.getClass().getSimpleName();
        }
    }

    // --------------------------------------------------------- 8 defcreds
    static final String[][] CREDS = {
            {"admin", "admin"}, {"admin", ""}, {"admin", "password"},
            {"admin", "1234"}, {"admin", "12345"}, {"admin", "123456"},
            {"admin", "12345678"}, {"admin", "admin123"}, {"admin", "changeme"},
            {"root", "root"}, {"root", "admin"}, {"root", "password"},
            {"root", "toor"}, {"root", "1234"}, {"root", "123456"},
            {"user", "user"}, {"guest", "guest"}, {"test", "test"},
            {"administrator", "administrator"}, {"pi", "raspberry"},
            {"ubnt", "ubnt"}, {"support", "support"}, {"cisco", "cisco"},
    };

    static final String[] LOGIN_PATHS = {
            "/", "/login", "/login.html", "/login.php", "/cgi-bin/luci",
            "/web/login", "/admin", "/admin/login", "/manager/html"
    };

    static String defaultCreds(String host) {
        String ip = resolve(host);
        if (ip == null) return "[!] حل فاشل: " + host;
        StringBuilder sb = new StringBuilder("[DEFCREDS] ").append(host)
                .append("\n  (فحص أزواج افتراضية معروفة — لا تخمين واسع)\n");

        // 1) FTP anonymous + defaults
        if (connect(ip, 21, 900)) {
            String r = ftpCheck(ip);
            sb.append("  FTP:21  → ").append(r).append('\n');
        }
        // 2) HTTP basic on common paths
        int[] webPorts = {80, 8080, 8000, 443, 8443};
        for (int p : webPorts) {
            if (!connect(ip, p, 700)) continue;
            boolean https = (p == 443 || p == 8443);
            String r = httpBasicCheck(ip, p, https);
            if (r != null) {
                sb.append("  HTTP:").append(p).append(" → ").append(r).append('\n');
            }
        }
        // 3) Telnet banner — detect if it accepts empty/known login (read banner only)
        if (connect(ip, 23, 800)) {
            String b = grabBanner(ip, 23);
            sb.append("  Telnet:23 → ").append(b != null
                    ? "banner: " + clip(firstLine(b), 70)
                    : "مفتوح (بلا banner)").append('\n');
        }
        // 4) Redis / Mongo no-auth (already in exposure, quick recheck)
        if (connect(ip, 6379, 600)) {
            String r = redisInfo(ip, 6379);
            if (r.contains("PONG")) sb.append("  Redis:6379 → ✗ بلا كلمة مرور\n");
        }
        sb.append("  ──\n  انتهى الفحص الافتراضي.\n");
        return sb.toString();
    }

    static String ftpCheck(String ip) {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress(ip, 21), 2500);
            s.setSoTimeout(2500);
            InputStream in = s.getInputStream();
            String banner = readLine(in);
            // anonymous
            s.getOutputStream().write("USER anonymous\r\n".getBytes("UTF-8"));
            s.getOutputStream().flush();
            String r1 = readLine(in);
            if (r1 != null && r1.startsWith("331")) {
                s.getOutputStream().write("PASS devprobe@example.com\r\n".getBytes("UTF-8"));
                s.getOutputStream().flush();
                String r2 = readLine(in);
                if (r2 != null && r2.startsWith("230")) {
                    return "✗ anonymous login مقبول — " + clip(banner, 50);
                }
            }
            // one default pair: admin/admin
            s.getOutputStream().write("USER admin\r\n".getBytes("UTF-8"));
            s.getOutputStream().flush();
            String a1 = readLine(in);
            if (a1 != null && a1.startsWith("331")) {
                s.getOutputStream().write("PASS admin\r\n".getBytes("UTF-8"));
                s.getOutputStream().flush();
                String a2 = readLine(in);
                if (a2 != null && a2.startsWith("230")) {
                    return "✗ admin:admin مقبول";
                }
            }
            return "مرفوض — " + clip(banner, 50);
        } catch (Throwable t) {
            return "خطأ: " + t.getClass().getSimpleName();
        } finally {
            try { s.close(); } catch (Throwable ignored) {}
        }
    }

    static String readLine(InputStream in) {
        try {
            StringBuilder sb = new StringBuilder();
            int c;
            while ((c = in.read()) >= 0 && c != '\n') {
                if (c != '\r') sb.append((char) c);
                if (sb.length() > 300) break;
            }
            return sb.toString();
        } catch (Throwable t) {
            return null;
        }
    }

    /** Try HTTP Basic with a small default set against login-ish paths. */
    static String httpBasicCheck(String ip, int port, boolean https) {
        String[] paths = {"/", "/admin", "/manager/html", "/login"};
        String[][] tries = {
                {"admin", "admin"}, {"admin", "1234"}, {"admin", "password"},
                {"root", "root"}, {"guest", "guest"},
        };
        for (String path : paths) {
            // detect 401 first
            try {
                HttpURLConnection c = openHttp(ip, port, path, https);
                c.setConnectTimeout(1200);
                c.setReadTimeout(1800);
                c.setRequestMethod("GET");
                c.setInstanceFollowRedirects(false);
                int code = c.getResponseCode();
                String www = c.getHeaderField("WWW-Authenticate");
                c.disconnect();
                if (code != 401 || www == null || !www.toLowerCase(Locale.US).contains("basic")) {
                    continue;
                }
                for (String[] cred : tries) {
                    String token = android.util.Base64.encodeToString(
                            (cred[0] + ":" + cred[1]).getBytes("UTF-8"),
                            android.util.Base64.NO_WRAP);
                    HttpURLConnection c2 = openHttp(ip, port, path, https);
                    c2.setConnectTimeout(1200);
                    c2.setReadTimeout(1800);
                    c2.setRequestMethod("GET");
                    c2.setInstanceFollowRedirects(false);
                    c2.setRequestProperty("Authorization", "Basic " + token);
                    int code2 = c2.getResponseCode();
                    c2.disconnect();
                    if (code2 == 200) {
                        return "✗ Basic " + cred[0] + ":" + cred[1]
                                + " مقبول على " + path;
                    }
                }
                return "401 Basic على " + path + " — الأزواج الافتراضية مرفوضة";
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    // ------------------------------------------------------------ 9 wifi
    static String wifiAudit(Context ctx) {
        StringBuilder sb = new StringBuilder("[WIFI AUDIT] — تدقيق إعدادات (قراءة فقط)\n");
        try {
            WifiManager wm = (WifiManager) ctx.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wm == null) return "[!] WifiManager غير متاح\n";
            wm.startScan();
            try { Thread.sleep(1500); } catch (InterruptedException ignored) {}
            List<ScanResult> results = wm.getScanResults();
            if (results == null || results.isEmpty()) {
                sb.append("  لا نتائج — تأكد من صلاحية الموقع/WiFi.\n");
                return sb.toString();
            }
            List<ScanResult> sorted = new ArrayList<ScanResult>(results);
            Collections.sort(sorted, new Comparator<ScanResult>() {
                @Override public int compare(ScanResult a, ScanResult b) {
                    return b.level - a.level;
                }
            });
            int open = 0, weak = 0, wep = 0, wps = 0;
            sb.append("  ").append(sorted.size()).append(" شبكة مرئية\n  ──\n");
            int shown = 0;
            for (ScanResult r : sorted) {
                String caps = r.capabilities == null ? "" : r.capabilities;
                String sec = wifiSec(caps);
                boolean isOpen = caps.contains("[OPEN]") || sec.equals("OPEN");
                boolean isWep = caps.contains("WEP");
                boolean hasWps = caps.contains("WPS");
                int level = r.level;
                if (isOpen) open++;
                if (isWep) wep++;
                if (hasWps) wps++;
                if (level < -80) weak++;
                boolean flag = isOpen || isWep || hasWps || level < -80;
                if (!flag && shown >= 18) continue;
                if (flag || shown < 12) {
                    sb.append("  ").append(flag ? "⚠" : "·").append(' ')
                            .append(clip(r.SSID, 24)).append("  ")
                            .append(level).append("dBm  ")
                            .append(sec);
                    if (hasWps) sb.append("  WPS");
                    if (flag) {
                        List<String> why = new ArrayList<String>();
                        if (isOpen) why.add("مفتوحة");
                        if (isWep) why.add("WEP قديم");
                        if (hasWps) why.add("WPS");
                        if (level < -80) why.add("إشارة ضعيفة");
                        sb.append("  ← ").append(TextUtils.join("، ", why));
                    }
                    sb.append('\n');
                    shown++;
                }
            }
            sb.append("  ──\n");
            sb.append("  ملخص: مفتوحة=").append(open)
                    .append("  WEP=").append(wep)
                    .append("  WPS=").append(wps)
                    .append("  إشارة ضعيفة=").append(weak).append('\n');
            sb.append("  ملاحظة: فحص التخمين لا يعمل من هاتف بدون monitor mode.\n");
            sb.append("  التوصية: أغلق WPS، حدّث WPA2→WPA3، ارفع قوة الإشارة.\n");
        } catch (Throwable t) {
            sb.append("[!] ").append(t).append('\n');
        }
        return sb.toString();
    }

    static String wifiSec(String caps) {
        if (caps.contains("WPA3")) return "WPA3";
        if (caps.contains("WPA2")) return "WPA2";
        if (caps.contains("WPA")) return "WPA";
        if (caps.contains("WEP")) return "WEP";
        if (caps.contains("OPEN") || caps.isEmpty()) return "OPEN";
        return "؟";
    }

    // -------------------------------------------------------------- util
    static String readAll(InputStream in, int max) {
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n, total = 0;
            while ((n = in.read(buf)) > 0 && total < max) {
                bo.write(buf, 0, n);
                total += n;
            }
            return bo.toString("UTF-8");
        } catch (Throwable t) {
            return "";
        } finally {
            try { in.close(); } catch (Throwable ignored) {}
        }
    }
}
