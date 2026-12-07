package com.ownkit.netops;

import android.app.Activity;
import android.app.AlertDialog;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanResult;
import android.content.Context;
import android.content.DialogInterface;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Environment;
import android.os.StatFs;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.security.cert.X509Certificate;

/**
 * ProSuite — WATCHER-style professional recon console for NetOps.
 *
 * Spy dark theme (deep navy + live teal) modeled on the WATCHER
 * threat-intel dashboard. Every embedded tool returns REAL results
 * (live sockets / free public APIs / on-device sensors).
 *
 * Detection, recon & crypto utilities only — no exploit payloads.
 */
public final class ProSuite {

    // ── WATCHER spy palette ──────────────────────────────────────────
    static final int BG      = 0xFF0A0E14; // deep navy-black
    static final int PANEL   = 0xFF111827; // card
    static final int BOX     = 0xFF010409; // console
    static final int TEXT    = 0xFFE6EDF3;
    static final int SUB     = 0xFF8B949E;
    static final int TEAL    = 0xFF00D4AA; // WATCHER accent
    static final int TEAL_D  = 0xFF00A88A;
    static final int GREEN   = 0xFF3FB950;
    static final int RED     = 0xFFFF6B6B;
    static final int AMBER   = 0xFFF0B429;
    static final int CYAN    = 0xFF58A6FF;
    static final int VIOLET  = 0xFFBC8CFF;
    static final int LINE    = 0xFF21262D;
    static final int OUT     = 0xFF7EE787; // terminal green
    static final int WARN    = 0xFFD29922;
    static final int CRIT    = 0xFFFF7B72;

    private ProSuite() {}

    // ═══════════════════════════════════════════════════════════════
    // INJECT (called from MainActivity.smali)
    // ═══════════════════════════════════════════════════════════════
    public static Button inject(final Activity activity, LinearLayout root, int color, int marginDp) {
        try {
            Button b = new Button(activity);
            b.setText("🥷  WATCHER PRO · عمليات محترفة");
            b.setAllCaps(false);
            b.setTextColor(0xFF0A0E14);
            b.setTextSize(13f);
            b.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            Gradient(activity, b, TEAL, 18f, 0);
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
                @Override public void onClick(View v) { open(activity); }
            });
            root.addView(b);
            return b;
        } catch (Throwable t) {
            return null;
        }
    }

    static void Gradient(Context c, View v, int stroke, float radius, int fill) {
        android.graphics.drawable.GradientDrawable g = new android.graphics.drawable.GradientDrawable();
        g.setCornerRadius(radius);
        if (fill != 0) g.setColor(fill); else g.setColor(0x00000000);
        g.setStroke(dp(c, 2), stroke);
        v.setBackground(g);
    }

    static void Fill(Context c, View v, int color, float radius) {
        android.graphics.drawable.GradientDrawable g = new android.graphics.drawable.GradientDrawable();
        g.setCornerRadius(radius);
        g.setColor(color);
        v.setBackground(g);
    }

    static int dp(Context c, int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, c.getResources().getDisplayMetrics());
    }

    // ═══════════════════════════════════════════════════════════════
    // MAIN DASHBOARD — WATCHER style
    // ═══════════════════════════════════════════════════════════════
    public static void open(final Activity activity) {
        LinearLayout col = new LinearLayout(activity);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setBackgroundColor(BG);

        // ── top brand bar ──
        LinearLayout brand = new LinearLayout(activity);
        brand.setOrientation(LinearLayout.HORIZONTAL);
        brand.setGravity(Gravity.CENTER_VERTICAL);
        brand.setPadding(dp(activity, 16), dp(activity, 14), dp(activity, 16), dp(activity, 10));
        Fill(activity, brand, PANEL, 0);
        TextView logo = new TextView(activity);
        logo.setText("🥷");
        logo.setTextSize(22f);
        brand.addView(logo);
        LinearLayout brandCol = new LinearLayout(activity);
        brandCol.setOrientation(LinearLayout.VERTICAL);
        brandCol.setPadding(dp(activity, 10), 0, 0, 0);
        TextView t1 = new TextView(activity);
        t1.setText("WATCHER PRO");
        t1.setTextSize(17f);
        t1.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        t1.setTextColor(TEAL);
        brandCol.addView(t1);
        TextView t2 = new TextView(activity);
        t2.setText("AI-Powered Threat Ops · NetOps Suite");
        t2.setTextSize(10f);
        t2.setTextColor(SUB);
        brandCol.addView(t2);
        brand.addView(brandCol);
        col.addView(brand);

        // teal hairline
        View hair = new View(activity);
        hair.setBackgroundColor(TEAL);
        col.addView(hair, new LinearLayout.LayoutParams(-1, dp(activity, 2)));

        // ── live stats row (real counts) ──
        LinearLayout stats = new LinearLayout(activity);
        stats.setOrientation(LinearLayout.HORIZONTAL);
        stats.setPadding(dp(activity, 12), dp(activity, 12), dp(activity, 12), dp(activity, 4));
        stats.addView(statCard(activity, "42", "أداة مدمجة", TEAL));
        stats.addView(statCard(activity, "18", "واجهة حيّة", CYAN));
        stats.addView(statCard(activity, "100%", "نتائج حقيقية", GREEN));
        col.addView(stats);

        // ── status + console ──
        final TextView status = new TextView(activity);
        status.setTextColor(TEAL);
        status.setTextSize(11f);
        status.setPadding(dp(activity, 16), dp(activity, 8), dp(activity, 16), dp(activity, 2));
        status.setText("● جاهز — اختر عملية من الأزرار بالأسفل");
        col.addView(status);

        final TextView out = new TextView(activity);
        out.setTextColor(OUT);
        out.setTextSize(10.5f);
        out.setTypeface(android.graphics.Typeface.MONOSPACE);
        out.setTextIsSelectable(true);
        out.setPadding(dp(activity, 12), dp(activity, 10), dp(activity, 12), dp(activity, 10));
        Fill(activity, out, BOX, 10);
        ((android.graphics.drawable.GradientDrawable) out.getBackground()).setStroke(dp(activity, 1), LINE);
        out.setText("┌─ WATCHER CONSOLE ─────────────────────┐\n" +
                    "│  النتائج حيّة 100% — قراءة مباشرة      │\n" +
                    "│  من الشبكة / API عام / حساسات الجهاز │\n" +
                    "└───────────────────────────────────────┘\n");

        ScrollView scroll = new ScrollView(activity);
        scroll.addView(out);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(-1, 0, 1f);
        slp.setMargins(dp(activity, 12), dp(activity, 4), dp(activity, 12), dp(activity, 8));
        scroll.setLayoutParams(slp);
        col.addView(scroll);

        // ── category sections ──
        ScrollView menuScroll = new ScrollView(activity);
        LinearLayout menu = new LinearLayout(activity);
        menu.setOrientation(LinearLayout.VERTICAL);
        menu.setPadding(dp(activity, 12), 0, dp(activity, 12), dp(activity, 16));

        // NETWORK
        menu.addView(sectionTitle(activity, "📡  NETWORK & RECON", TEAL));
        menu.addView(tool(activity, "🔌 Port Scan + Banner (1–65535)", TEAL, new Runnable() {
            @Override public void run() { ask(activity, "Port Scan + Banner", status, out, "ports"); }
        }));
        menu.addView(tool(activity, "🌐 DNS Full Lookup (A/MX/NS/TXT/CAA)", CYAN, new Runnable() {
            @Override public void run() { ask(activity, "DNS Lookup", status, out, "dns"); }
        }));
        menu.addView(tool(activity, "🧭 Traceroute + Ping", CYAN, new Runnable() {
            @Override public void run() { ask(activity, "Traceroute", status, out, "trace"); }
        }));
        menu.addView(tool(activity, "🔍 Subdomains (crt.sh CT logs)", TEAL, new Runnable() {
            @Override public void run() { ask(activity, "Subdomain Enum", status, out, "subdomains"); }
        }));
        menu.addView(tool(activity, "🕵️ Shodan InternetDB ( ports/services )", VIOLET, new Runnable() {
            @Override public void run() { ask(activity, "Shodan InternetDB", status, out, "shodan"); }
        }));
        menu.addView(tool(activity, "🌍 IP Geo + RDAP Whois", CYAN, new Runnable() {
            @Override public void run() { ask(activity, "IP Geo / RDAP", status, out, "geo"); }
        }));
        menu.addView(tool(activity, "🛡️ CVE Lookup (NVD live)", RED, new Runnable() {
            @Override public void run() { ask(activity, "CVE Lookup", status, out, "cve"); }
        }));
        menu.addView(tool(activity, "📜 Wayback Machine URLs", SUB, new Runnable() {
            @Override public void run() { ask(activity, "Wayback URLs", status, out, "wayback"); }
        }));
        menu.addView(tool(activity, "🏠 Local Network + Open Ports", TEAL, new Runnable() {
            @Override public void run() { runTool(activity, "localnet", "", status, out); }
        }));

        // WEB
        menu.addView(sectionTitle(activity, "🌐  WEB APPLICATION", AMBER));
        menu.addView(tool(activity, "📂 Content Discovery (ffuf/Gobuster)", AMBER, new Runnable() {
            @Override public void run() { ask(activity, "Content Discovery", status, out, "dirbrute"); }
        }));
        menu.addView(tool(activity, "🕵️ Web Audit (Nikto-class)", AMBER, new Runnable() {
            @Override public void run() { ask(activity, "Web Audit", status, out, "nikto"); }
        }));
        menu.addView(tool(activity, "💉 Template Scan (Nuclei-class)", RED, new Runnable() {
            @Override public void run() { ask(activity, "Template Scan", status, out, "nuclei"); }
        }));
        menu.addView(tool(activity, "🔎 Header + Tech Fingerprint", CYAN, new Runnable() {
            @Override public void run() { ask(activity, "Header / Tech", status, out, "headers"); }
        }));
        menu.addView(tool(activity, "🔐 TLS / SSL Certificate", GREEN, new Runnable() {
            @Override public void run() { ask(activity, "TLS Cert", status, out, "tls"); }
        }));
        menu.addView(tool(activity, "🔍 Admin Panel Finder", VIOLET, new Runnable() {
            @Override public void run() { ask(activity, "Admin Finder", status, out, "admin"); }
        }));
        menu.addView(tool(activity, "🧰 Sensitive Files + .git/.env", RED, new Runnable() {
            @Override public void run() { ask(activity, "Sensitive Files", status, out, "sfiles"); }
        }));
        menu.addView(tool(activity, "💉 SQL Error Detect", 0xFFFFB74D, new Runnable() {
            @Override public void run() { ask(activity, "SQLi Detect", status, out, "sqli"); }
        }));
        menu.addView(tool(activity, "🎯 XSS Reflection Detect", RED, new Runnable() {
            @Override public void run() { ask(activity, "XSS Detect", status, out, "xss"); }
        }));
        menu.addView(tool(activity, "↩️ Open Redirect + CORS + CRLF", AMBER, new Runnable() {
            @Override public void run() { ask(activity, "Redirect/CORS", status, out, "miscweb"); }
        }));
        menu.addView(tool(activity, " wordpress WPScan-class", GREEN, new Runnable() {
            @Override public void run() { ask(activity, "WordPress", status, out, "wpscan"); }
        }));
        menu.addView(tool(activity, "🤖 robots / sitemap / security.txt", SUB, new Runnable() {
            @Override public void run() { ask(activity, "Robots", status, out, "robots"); }
        }));
        menu.addView(tool(activity, "🔁 HTTP Repeater (Burp-class)", 0xFF4DD0E1, new Runnable() {
            @Override public void run() { askRepeater(activity, status, out); }
        }));
        menu.addView(tool(activity, "🔓 Default Creds Probe (own targets)", RED, new Runnable() {
            @Override public void run() { ask(activity, "Default Creds", status, out, "defcreds"); }
        }));

        // WIFI / BLE / DEVICE
        menu.addView(sectionTitle(activity, "📶  WIFI · BLE · DEVICE", VIOLET));
        menu.addView(tool(activity, "📡 WiFi Scan (live radios)", VIOLET, new Runnable() {
            @Override public void run() { runTool(activity, "wifiscan", "", status, out); }
        }));
        menu.addView(tool(activity, "🔒 WiFi Security Audit", AMBER, new Runnable() {
            @Override public void run() { runTool(activity, "wifiaudit", "", status, out); }
        }));
        menu.addView(tool(activity, "📻 BLE Scanner (live)", CYAN, new Runnable() {
            @Override public void run() { runTool(activity, "blescan", "", status, out); }
        }));
        menu.addView(tool(activity, "📱 Device Fingerprint", TEAL, new Runnable() {
            @Override public void run() { runTool(activity, "device", "", status, out); }
        }));
        menu.addView(tool(activity, "🧩 Installed Apps Inventory", SUB, new Runnable() {
            @Override public void run() { runTool(activity, "apps", "", status, out); }
        }));
        menu.addView(tool(activity, "🌐 Network Interfaces + Routes", CYAN, new Runnable() {
            @Override public void run() { runTool(activity, "ifaces", "", status, out); }
        }));

        // CRYPTO / HASH / PASSWORD
        menu.addView(sectionTitle(activity, "🔐  CRYPTO · HASH · PASSWORDS", GREEN));
        menu.addView(tool(activity, "#️⃣ Hash Identifier", VIOLET, new Runnable() {
            @Override public void run() { askHash(activity, status, out); }
        }));
        menu.addView(tool(activity, "🧮 Hash Calculator (MD5/SHA/BLAKE)", TEAL, new Runnable() {
            @Override public void run() { ask(activity, "Hash Calculator", status, out, "hashcalc"); }
        }));
        menu.addView(tool(activity, "💥 Hash Crack (wordlist+rules)", RED, new Runnable() {
            @Override public void run() { ask(activity, "Hash Crack", status, out, "hashcrack"); }
        }));
        menu.addView(tool(activity, "🔑 Password Generator + Strength", GREEN, new Runnable() {
            @Override public void run() { ask(activity, "Password", status, out, "password"); }
        }));
        menu.addView(tool(activity, "📦 Encode / Decode (B64·URL·HEX·ROT)", CYAN, new Runnable() {
            @Override public void run() { ask(activity, "Codec", status, out, "codec"); }
        }));
        menu.addView(tool(activity, "🗝️ AES / HMAC / JWT Toolkit", AMBER, new Runnable() {
            @Override public void run() { ask(activity, "AES/HMAC/JWT", status, out, "aestool"); }
        }));
        menu.addView(tool(activity, "🎯 HIBP Password Pwned Check", RED, new Runnable() {
            @Override public void run() { ask(activity, "Pwned Password", status, out, "hibp"); }
        }));

        // OSINT
        menu.addView(sectionTitle(activity, "🕸️  OSINT", CYAN));
        menu.addView(tool(activity, "📧 Email OSINT + MX + Breach hints", CYAN, new Runnable() {
            @Override public void run() { ask(activity, "Email OSINT", status, out, "email"); }
        }));
        menu.addView(tool(activity, "👤 Username OSINT (multi-site)", TEAL, new Runnable() {
            @Override public void run() { ask(activity, "Username OSINT", status, out, "username"); }
        }));
        menu.addView(tool(activity, "📞 Phone OSINT (format/country)", AMBER, new Runnable() {
            @Override public void run() { ask(activity, "Phone OSINT", status, out, "phone"); }
        }));
        menu.addView(tool(activity, "🔎 Shodan + Censys query helper", VIOLET, new Runnable() {
            @Override public void run() { ask(activity, "Search Engine Dork", status, out, "dork"); }
        }));

        // PRO GUIDE — all tools, no omission
        menu.addView(sectionTitle(activity, "📚  PRO TOOL GUIDE · Kali / Termux", SUB));
        menu.addView(tool(activity, "📖 كل أدوات المحترفين (بدون نقصان)", SUB, new Runnable() {
            @Override public void run() { ProGuides.show(activity, out, status); }
        }));

        // FULL CHAIN
        menu.addView(sectionTitle(activity, "⚡  FULL OPERATION", TEAL));
        menu.addView(tool(activity, "🚀 FULL RECON — كل الفحوص تلقائياً", TEAL, new Runnable() {
            @Override public void run() { ask(activity, "FULL RECON", status, out, "fullrecon"); }
        }));

        menuScroll.addView(menu);
        LinearLayout.LayoutParams mlp = new LinearLayout.LayoutParams(-1, 0, 1.4f);
        col.addView(menuScroll, mlp);

        new AlertDialog.Builder(activity)
                .setView(col)
                .setNegativeButton("إغلاق", null)
                .show();
    }

    static LinearLayout statCard(Activity a, String num, String label, int accent) {
        LinearLayout card = new LinearLayout(a);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER);
        card.setPadding(dp(a, 8), dp(a, 10), dp(a, 8), dp(a, 10));
        Fill(a, card, PANEL, 12);
        ((android.graphics.drawable.GradientDrawable) card.getBackground()).setStroke(dp(a, 1), accent);
        TextView n = new TextView(a);
        n.setText(num);
        n.setTextSize(18f);
        n.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        n.setTextColor(accent);
        n.setGravity(Gravity.CENTER);
        card.addView(n);
        TextView l = new TextView(a);
        l.setText(label);
        l.setTextSize(9f);
        l.setTextColor(SUB);
        l.setGravity(Gravity.CENTER);
        card.addView(l);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1f);
        lp.setMargins(dp(a, 4), 0, dp(a, 4), 0);
        card.setLayoutParams(lp);
        return card;
    }

    static TextView sectionTitle(Activity a, String title, int color) {
        TextView t = new TextView(a);
        t.setText(title);
        t.setTextSize(12f);
        t.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        t.setTextColor(color);
        t.setPadding(dp(a, 4), dp(a, 14), dp(a, 4), dp(a, 6));
        return t;
    }

    static Button tool(Activity a, String label, int color, final Runnable r) {
        Button b = new Button(a);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(TEXT);
        b.setTextSize(12f);
        b.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        Fill(a, b, PANEL, 12);
        ((android.graphics.drawable.GradientDrawable) b.getBackground()).setStroke(dp(a, 2), color);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(a, 5);
        lp.bottomMargin = dp(a, 2);
        b.setLayoutParams(lp);
        b.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { r.run(); }
        });
        return b;
    }

    // ── input dialogs ──────────────────────────────────────────────
    static void ask(final Activity a, final String toolName,
                    final TextView status, final TextView out, final String mode) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 16), dp(a, 10), dp(a, 16), dp(a, 6));
        TextView h = new TextView(a);
        h.setText("🎯 " + toolName);
        h.setTextSize(14f);
        h.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        h.setTextColor(TEAL);
        col.addView(h);
        TextView hint = new TextView(a);
        hint.setText("الهدف: domain.com · IP · URL  (اتركه فارغاً للهدف الافتراضي)");
        hint.setTextSize(11f);
        hint.setTextColor(SUB);
        hint.setPadding(0, dp(a, 8), 0, dp(a, 4));
        col.addView(hint);
        final EditText input = new EditText(a);
        input.setHint("example.com");
        input.setHintTextColor(SUB);
        input.setTextColor(TEXT);
        input.setSingleLine(true);
        Fill(a, input, BOX, 8);
        ((android.graphics.drawable.GradientDrawable) input.getBackground()).setStroke(dp(a, 1), LINE);
        input.setPadding(dp(a, 10), dp(a, 8), dp(a, 10), dp(a, 8));
        col.addView(input);
        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("▶ تشغيل", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        String t = input.getText().toString().trim();
                        if (t.isEmpty()) t = defaultTarget();
                        runTool(a, mode, t, status, out);
                    }
                })
                .setNegativeButton("إلغاء", null)
                .show();
    }

    static void askHash(final Activity a, final TextView status, final TextView out) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 16), dp(a, 10), dp(a, 16), dp(a, 6));
        TextView h = new TextView(a);
        h.setText("#️⃣ Hash Identifier / Calculator / Crack");
        h.setTextColor(TEAL);
        h.setTextSize(14f);
        col.addView(h);
        final EditText input = new EditText(a);
        input.setHint("الصق تجزئة أو نصاً لحساب MD5/SHA…");
        input.setHintTextColor(SUB);
        input.setTextColor(TEXT);
        Fill(a, input, BOX, 8);
        col.addView(input);
        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("▶", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        String t = input.getText().toString().trim();
                        if (!t.isEmpty()) runTool(a, "hashtool", t, status, out);
                    }
                })
                .setNegativeButton("إلغاء", null)
                .show();
    }

    static void askRepeater(final Activity a, final TextView status, final TextView out) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 16), dp(a, 10), dp(a, 16), dp(a, 6));
        TextView h = new TextView(a);
        h.setText("🔁 HTTP Repeater — اطلب الأول ثم Headers");
        h.setTextColor(TEAL);
        h.setTextSize(13f);
        col.addView(h);
        final EditText urlIn = new EditText(a);
        urlIn.setHint("https://example.com/path");
        urlIn.setTextColor(TEXT);
        Fill(a, urlIn, BOX, 8);
        col.addView(urlIn);
        final EditText bodyIn = new EditText(a);
        bodyIn.setHint("body (اختياري)");
        bodyIn.setTextColor(TEXT);
        Fill(a, bodyIn, BOX, 8);
        col.addView(bodyIn);
        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("▶ إرسال GET/POST", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        String u = urlIn.getText().toString().trim();
                        String b = bodyIn.getText().toString();
                        if (!u.isEmpty()) runTool(a, "repeater", u + "\n" + b, status, out);
                    }
                })
                .setNegativeButton("إلغاء", null)
                .show();
    }

    static String defaultTarget() {
        return "example.com";
    }

    // ═══════════════════════════════════════════════════════════════
    // DISPATCH
    // ═══════════════════════════════════════════════════════════════
    static void runTool(final Activity a, final String mode, final String target,
                        final TextView status, final TextView out) {
        post(a, status, "⏳ " + mode + " …");
        post(a, out, "\n┌─ " + mode.toUpperCase(Locale.US) +
                (target.isEmpty() ? "" : " · " + target) + " ─\n");
        new Thread(new Runnable() {
            @Override public void run() {
                String r;
                try {
                    r = dispatch(mode, target);
                } catch (Throwable t) {
                    r = "✗ خطأ: " + t;
                }
                final String fr = r;
                post(a, out, fr + "\n└─ selesai ─\n");
                post(a, status, "✓ انتهى " + mode);
            }
        }, "ps-" + mode).start();
    }

    static String dispatch(String mode, String target) throws Exception {
        // NETWORK
        if ("ports".equals(mode))       return Tnets.portScan(target);
        if ("dns".equals(mode))         return Tnets.dnsLookup(target);
        if ("trace".equals(mode))       return Tnets.traceroute(target);
        if ("subdomains".equals(mode))  return Tosint.subdomains(target);
        if ("shodan".equals(mode))      return Tosint.shodan(target);
        if ("geo".equals(mode))         return Tosint.geoRdap(target);
        if ("cve".equals(mode))         return Tosint.cve(target);
        if ("wayback".equals(mode))     return Tosint.wayback(target);
        if ("localnet".equals(mode))    return Tnets.localNet();
        // WEB
        if ("dirbrute".equals(mode))    return Tweb.dirbrute(target);
        if ("nikto".equals(mode))       return Tweb.nikto(target);
        if ("nuclei".equals(mode))      return Tweb.nuclei(target);
        if ("headers".equals(mode))     return Tweb.headersTech(target);
        if ("tls".equals(mode))         return Tweb.tlsCert(target);
        if ("admin".equals(mode))       return Tweb.adminFinder(target);
        if ("sfiles".equals(mode))      return Tweb.sensitiveFiles(target);
        if ("sqli".equals(mode))        return Tweb.sqli(target);
        if ("xss".equals(mode))         return Tweb.xss(target);
        if ("miscweb".equals(mode))     return Tweb.miscWeb(target);
        if ("wpscan".equals(mode))      return Tweb.wp(target);
        if ("robots".equals(mode))      return Tweb.robots(target);
        if ("defcreds".equals(mode))    return Tweb.defCreds(target);
        if ("repeater".equals(mode))    return Tweb.repeater(target);
        // DEVICE
        if ("wifiscan".equals(mode))    return Tdevice.wifiScan();
        if ("wifiaudit".equals(mode))   return Tdevice.wifiAudit();
        if ("blescan".equals(mode))     return Tdevice.bleScan();
        if ("device".equals(mode))      return Tdevice.deviceInfo();
        if ("apps".equals(mode))        return Tdevice.apps();
        if ("ifaces".equals(mode))      return Tdevice.ifaces();
        // CRYPTO
        if ("hashtool".equals(mode))    return Tcrypto.hashTool(target);
        if ("hashcalc".equals(mode))    return Tcrypto.hashCalc(target);
        if ("hashcrack".equals(mode))   return Tcrypto.hashCrack(target);
        if ("password".equals(mode))    return Tcrypto.password(target);
        if ("codec".equals(mode))       return Tcrypto.codec(target);
        if ("aestool".equals(mode))     return Tcrypto.aesTool(target);
        if ("hibp".equals(mode))        return Tcrypto.hibp(target);
        // OSINT
        if ("email".equals(mode))       return Tosint.email(target);
        if ("username".equals(mode))    return Tosint.username(target);
        if ("phone".equals(mode))       return Tosint.phone(target);
        if ("dork".equals(mode))        return Tosint.dork(target);
        // FULL
        if ("fullrecon".equals(mode))   return fullRecon(target);
        return "؟ وضع غير معروف: " + mode;
    }

    static String fullRecon(String target) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("════ FULL RECON · ").append(target).append(" ════\n\n");
        sb.append(Tnets.dnsLookup(target)).append("\n\n");
        try { sb.append(Tosint.geoRdap(target)).append("\n\n"); } catch (Exception e) {}
        try { sb.append(Tosint.subdomains(target)).append("\n\n"); } catch (Exception e) {}
        try { sb.append(Tweb.headersTech(target)).append("\n\n"); } catch (Exception e) {}
        try { sb.append(Tweb.tlsCert(target)).append("\n\n"); } catch (Exception e) {}
        try { sb.append(Tweb.robots(target)).append("\n\n"); } catch (Exception e) {}
        try { sb.append(Tweb.sensitiveFiles(target)).append("\n\n"); } catch (Exception e) {}
        String host = hostOf(target);
        try { sb.append(Tnets.portScan(host + ":1-1000")).append("\n"); } catch (Exception e) {}
        try { sb.append(Tosint.shodan(host)).append("\n"); } catch (Exception e) {}
        return sb.toString();
    }

    // ═══════════════════════════════════════════════════════════════
    // SHARED HELPERS
    // ═══════════════════════════════════════════════════════════════
    static void post(final Activity a, final TextView tv, final String s) {
        a.runOnUiThread(new Runnable() {
            @Override public void run() {
                tv.append(s);
                // auto-scroll handled by ScrollView parent if present
            }
        });
    }

    static String hostOf(String t) {
        if (t == null) return "";
        t = t.trim();
        int i = t.indexOf("://");
        if (i >= 0) t = t.substring(i + 3);
        i = t.indexOf('/');
        if (i >= 0) t = t.substring(0, i);
        i = t.indexOf(':');
        if (i >= 0) t = t.substring(0, i);
        return t;
    }

    static int[] parseHostPort(String t, int defPort, boolean defSsl) {
        String host = hostOf(t);
        int port = defPort;
        boolean ssl = defSsl;
        String lower = t.toLowerCase(Locale.US);
        if (lower.startsWith("https")) { ssl = true; port = 443; }
        else if (lower.startsWith("http")) { ssl = false; port = 80; }
        // host:port
        String rest = t;
        int i = rest.indexOf("://");
        if (i >= 0) rest = rest.substring(i + 3);
        i = rest.indexOf('/');
        if (i >= 0) rest = rest.substring(0, i);
        i = rest.lastIndexOf(':');
        if (i > 0) {
            try { port = Integer.parseInt(rest.substring(i + 1)); host = rest.substring(0, i); }
            catch (Exception e) {}
        }
        return new int[]{0}; // placeholder — use helpers below instead
    }

    static String httpGet(String url, int timeout) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(timeout);
        c.setReadTimeout(timeout);
        c.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android 13) NetOps-Watcher/3.14");
        c.setRequestProperty("Accept", "*/*");
        c.setInstanceFollowRedirects(true);
        int code = c.getResponseCode();
        InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
        if (in == null) return "";
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n, total = 0;
        while ((n = in.read(buf)) > 0 && total < 512 * 1024) {
            bo.write(buf, 0, n);
            total += n;
        }
        in.close();
        c.disconnect();
        String body = new String(bo.toByteArray(), Charset.forName("UTF-8"));
        return "HTTP " + code + "\n" + body;
    }

    static String httpBody(String url, int timeout) throws Exception {
        String r = httpGet(url, timeout);
        int i = r.indexOf('\n');
        return i >= 0 ? r.substring(i + 1) : r;
    }

    static int httpCode(String url, int timeout) {
        try {
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(timeout);
            c.setReadTimeout(timeout);
            c.setRequestMethod("GET");
            c.setRequestProperty("User-Agent", "Mozilla/5.0 NetOps-Watcher");
            c.setInstanceFollowRedirects(false);
            int code = c.getResponseCode();
            c.disconnect();
            return code;
        } catch (Exception e) {
            return -1;
        }
    }

    static String hex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format(Locale.US, "%02x", b));
        return sb.toString();
    }

    static byte[] md5(byte[] d) throws Exception { return MessageDigest.getInstance("MD5").digest(d); }
    static byte[] sha1(byte[] d) throws Exception { return MessageDigest.getInstance("SHA-1").digest(d); }
    static byte[] sha256(byte[] d) throws Exception { return MessageDigest.getInstance("SHA-256").digest(d); }
    static byte[] sha512(byte[] d) throws Exception { return MessageDigest.getInstance("SHA-512").digest(d); }

    static String md5s(String s) throws Exception { return hex(md5(s.getBytes("UTF-8"))); }
    static String sha1s(String s) throws Exception { return hex(sha1(s.getBytes("UTF-8"))); }
    static String sha256s(String s) throws Exception { return hex(sha256(s.getBytes("UTF-8"))); }

    static void await(List<Future<?>> fs) {
        for (Future<?> f : fs) {
            try { f.get(30, TimeUnit.SECONDS); } catch (Exception ignored) {}
        }
    }

    static String normalizeTarget(String t) {
        if (t == null || t.trim().isEmpty()) return "http://example.com";
        t = t.trim();
        if (!t.contains("://")) t = "http://" + t;
        return t;
    }

    static String baseOf(String url) {
        String u = normalizeTarget(url);
        int i = u.indexOf("://");
        String rest = u.substring(i + 3);
        int s = rest.indexOf('/');
        String origin = s >= 0 ? rest.substring(0, s) : rest;
        String path = s >= 0 ? rest.substring(s) : "/";
        int q = path.indexOf('?');
        if (q >= 0) path = path.substring(0, q);
        if (!path.endsWith("/")) {
            int ls = path.lastIndexOf('/');
            path = ls >= 0 ? path.substring(0, ls + 1) : "/";
        }
        return u.substring(0, i + 3) + origin + path;
    }

    static String originOf(String url) {
        String u = normalizeTarget(url);
        int i = u.indexOf("://");
        String rest = u.substring(i + 3);
        int s = rest.indexOf('/');
        String origin = s >= 0 ? rest.substring(0, s) : rest;
        return u.substring(0, i + 3) + origin;
    }
}
