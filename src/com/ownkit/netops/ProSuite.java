package com.ownkit.netops;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * ProSuite — BLACK OPS · Intelligence Agency console for NetOps.
 *
 * Classified aesthetic: pure black ops floor, blood-red criticals,
 * gold clearance stamps, terminal-green intel feed. Professional
 * operation cards, clear status lines, readable structured data.
 *
 * Detection & recon only — live sockets / free APIs / device sensors.
 */
public final class ProSuite {

    // ── BLACK OPS palette ───────────────────────────────────────────
    static final int BG      = 0xFF050506; // ops floor
    static final int PANEL   = 0xFF0E0E12; // op card
    static final int PANEL2  = 0xFF14141A; // elevated
    static final int BOX     = 0xFF030304; // intel feed
    static final int TEXT    = 0xFFECECF1; // silver white
    static final int SUB     = 0xFF8A8A96; // muted
    static final int DIM     = 0xFF55555F; // faint
    static final int GOLD    = 0xFFC9A227; // clearance / classified
    static final int GOLD_H  = 0xFFE8C547;
    static final int RED     = 0xFFE63946; // critical
    static final int RED_D   = 0xFFB02A37;
    static final int GREEN   = 0xFF2ECC71; // ok / live
    static final int GREEN_T = 0xFF39FF14; // terminal feed
    static final int AMBER   = 0xFFF5A623; // warn
    static final int CYAN    = 0xFF4ECDC4; // secondary intel
    static final int VIOLET  = 0xFF9B7EDE;
    static final int LINE    = 0xFF1C1C22;
    static final int LINE_H  = 0xFF2A2A33;
    static final int OUT     = 0xFF39FF14; // matrix green
    static final int STAMP   = 0x33C9A227; // stamp wash

    private ProSuite() {}

    // ═══════════════════════════════════════════════════════════════
    // INJECT
    // ═══════════════════════════════════════════════════════════════
    public static Button inject(final Activity activity, LinearLayout root, int color, int marginDp) {
        try {
            Button b = new Button(activity);
            b.setText("⬢  BLACK OPS · عمليات سرّية");
            b.setAllCaps(false);
            b.setTextColor(0xFF050506);
            b.setTextSize(13.5f);
            b.setTypeface(Typeface.DEFAULT_BOLD);
            b.setGravity(Gravity.CENTER);
            fill(activity, b, GOLD, 6f);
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

    // ── primitives ──────────────────────────────────────────────────
    static int dp(Context c, int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, c.getResources().getDisplayMetrics());
    }

    static void fill(Context c, View v, int color, float radius) {
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(radius);
        g.setColor(color);
        v.setBackground(g);
    }

    static void stroke(Context c, View v, int stroke, int fill, float radius, float w) {
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(radius);
        g.setColor(fill);
        g.setStroke(dp(c, (int) w), stroke);
        v.setBackground(g);
    }

    static TextView label(Activity a, String text, int color, float size, boolean bold) {
        TextView t = new TextView(a);
        t.setText(text);
        t.setTextSize(size);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    // ═══════════════════════════════════════════════════════════════
    // MAIN — BLACK OPS TERMINAL
    // ═══════════════════════════════════════════════════════════════
    public static void open(final Activity activity) {
        LinearLayout col = new LinearLayout(activity);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setBackgroundColor(BG);

        // ── CLASSIFIED header ──
        LinearLayout head = new LinearLayout(activity);
        head.setOrientation(LinearLayout.VERTICAL);
        head.setPadding(dp(activity, 18), dp(activity, 14), dp(activity, 18), dp(activity, 10));
        fill(activity, head, PANEL, 0);

        TextView stamp = new TextView(activity);
        stamp.setText("▰▰▰  C L A S S I F I E D  ·  NOFORN  ▰▰▰");
        stamp.setTextSize(9.5f);
        stamp.setTypeface(Typeface.DEFAULT_BOLD);
        stamp.setTextColor(GOLD);
        stamp.setLetterSpacing(0.25f);
        stamp.setGravity(Gravity.CENTER);
        head.addView(stamp);

        TextView brand = new TextView(activity);
        brand.setText("⬢ NETOPS");
        brand.setTextSize(24f);
        brand.setTypeface(Typeface.DEFAULT_BOLD);
        brand.setTextColor(TEXT);
        brand.setLetterSpacing(0.12f);
        brand.setPadding(0, dp(activity, 8), 0, 0);
        head.addView(brand);

        TextView div = new TextView(activity);
        div.setText("BLACK OPS DIVISION  ·  SIGINT / CYBINT / OSINT");
        div.setTextSize(10f);
        div.setTextColor(GOLD);
        div.setLetterSpacing(0.08f);
        head.addView(div);

        // status strip
        LinearLayout strip = new LinearLayout(activity);
        strip.setOrientation(LinearLayout.HORIZONTAL);
        strip.setPadding(0, dp(activity, 12), 0, 0);
        strip.addView(chip(activity, "● CLEARANCE: TOP", GREEN));
        strip.addView(chip(activity, "◆ CHANNEL: ENC", GOLD));
        strip.addView(chip(activity, "◉ LINK: LIVE", GREEN));
        head.addView(strip);
        col.addView(head);

        // gold hairline
        View hair = new View(activity);
        hair.setBackgroundColor(GOLD);
        col.addView(hair, new LinearLayout.LayoutParams(-1, dp(activity, 3)));

        // ── briefing stats ──
        LinearLayout stats = new LinearLayout(activity);
        stats.setOrientation(LinearLayout.HORIZONTAL);
        stats.setPadding(dp(activity, 14), dp(activity, 12), dp(activity, 14), dp(activity, 4));
        stats.addView(stat(activity, "42", "OPS LOADED", GOLD));
        stats.addView(stat(activity, "18", "LIVE FEEDS", GREEN));
        stats.addView(stat(activity, "100%", "REAL DATA", CYAN));
        col.addView(stats);

        // ── status line ──
        final TextView status = new TextView(activity);
        status.setTextColor(GOLD_H);
        status.setTextSize(11.5f);
        status.setTypeface(Typeface.MONOSPACE);
        status.setPadding(dp(activity, 16), dp(activity, 8), dp(activity, 16), dp(activity, 2));
        status.setText("▸ STANDBY — اختر قسماً ثم اضغط ▶ على أي عملية");
        col.addView(status);

        // ── intel feed (مختصر) ──
        final TextView out = new TextView(activity);
        out.setTextColor(OUT);
        out.setTextSize(10.5f);
        out.setTypeface(Typeface.MONOSPACE);
        out.setTextIsSelectable(true);
        out.setPadding(dp(activity, 14), dp(activity, 12), dp(activity, 14), dp(activity, 12));
        stroke(activity, out, LINE_H, BOX, 4f, 1.5f);
        out.setText(
            "── SECURE INTEL FEED · CHANNEL 0xA7 ──\n" +
            "النتائج الحيّة تظهر هنا — اختر عملية ▶\n");

        ScrollView feedScroll = new ScrollView(activity);
        feedScroll.addView(out);
        LinearLayout.LayoutParams flp = new LinearLayout.LayoutParams(-1, 0, 0.8f);
        flp.setMargins(dp(activity, 14), dp(activity, 6), dp(activity, 14), dp(activity, 6));
        feedScroll.setLayoutParams(flp);
        col.addView(feedScroll);

        // ══════════════ تبويبات الأقسام ══════════════
        final LinearLayout[] secs = new LinearLayout[6];
        final TextView[] tabViews = new TextView[6];
        final String[] tabLabels = {
                "📡 SIGINT", "🌐 WEBINT", "📱 DEVINT", "🔐 CYBINT", "🕵 OSINT", "⭐ COMMAND"};
        final int[] tabColors = {GOLD, AMBER, VIOLET, GREEN, CYAN, GOLD};

        HorizontalScrollView tabsScroll = new HorizontalScrollView(activity);
        tabsScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout tabsRow = new LinearLayout(activity);
        tabsRow.setOrientation(LinearLayout.HORIZONTAL);
        tabsRow.setPadding(dp(activity, 12), dp(activity, 8), dp(activity, 12), dp(activity, 2));
        for (int i = 0; i < 6; i++) {
            final TextView t = new TextView(activity);
            t.setText("  " + tabLabels[i] + "  ");
            t.setTextSize(11f);
            t.setTypeface(Typeface.DEFAULT_BOLD);
            t.setTextColor(SUB);
            GradientDrawable tg = new GradientDrawable();
            tg.setCornerRadius(dp(activity, 15));
            tg.setColor(PANEL);
            tg.setStroke(dp(activity, 1), LINE_H);
            t.setBackground(tg);
            t.setPadding(dp(activity, 12), dp(activity, 7), dp(activity, 12), dp(activity, 7));
            LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(-2, -2);
            tlp.setMarginEnd(dp(activity, 6));
            t.setLayoutParams(tlp);
            t.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    int sel = -1;
                    for (int i = 0; i < 6; i++) if (tabViews[i] == v) sel = i;
                    if (sel < 0) return;
                    for (int i = 0; i < 6; i++) {
                        secs[i].setVisibility(i == sel ? View.VISIBLE : View.GONE);
                        GradientDrawable g = new GradientDrawable();
                        g.setCornerRadius(dp(activity, 15));
                        if (i == sel) {
                            g.setColor(tabColors[i]);
                            tabViews[i].setTextColor(0xFF050506);
                        } else {
                            g.setColor(PANEL);
                            g.setStroke(dp(activity, 1), LINE_H);
                            tabViews[i].setTextColor(SUB);
                        }
                        tabViews[i].setBackground(g);
                    }
                }
            });
            tabsRow.addView(t);
            tabViews[i] = t;
        }
        tabsScroll.addView(tabsRow);
        col.addView(tabsScroll);

        // ══════════════ لوحة العمليات (مبوّبة) ══════════════
        ScrollView boardScroll = new ScrollView(activity);
        LinearLayout board = new LinearLayout(activity);
        board.setOrientation(LinearLayout.VERTICAL);
        board.setPadding(dp(activity, 14), dp(activity, 4), dp(activity, 14), dp(activity, 20));

        // ── SIGINT ──
        secs[0] = section(activity, "SIGINT  ·  إشارة وشبكة", GOLD);
        secs[0].addView(op(activity, "OP-01", "Port Scan + Banner", "فحص منافس واستخراج البانر", GOLD,
            askR(activity, status, out, "ports")));
        secs[0].addView(op(activity, "OP-02", "DNS Intelligence", "سجلات A/MX/NS/TXT/CAA عبر DoH", CYAN,
            askR(activity, status, out, "dns")));
        secs[0].addView(op(activity, "OP-03", "Route Trace + Ping", "مسار الاتصال وزمن الاستجابة", CYAN,
            askR(activity, status, out, "trace")));
        secs[0].addView(op(activity, "OP-04", "Subdomain Harvest", "شهادات CT من crt.sh", GOLD,
            askR(activity, status, out, "subdomains")));
        secs[0].addView(op(activity, "OP-05", "Shodan InternetDB", "منافس وخدمات مكشوفة عالمياً", VIOLET,
            askR(activity, status, out, "shodan")));
        secs[0].addView(op(activity, "OP-06", "Geo + RDAP Whois", "ملكية النطاق والسجل الجغرافي", CYAN,
            askR(activity, status, out, "geo")));
        secs[0].addView(op(activity, "OP-07", "CVE Intel (NVD)", "ثغرات معروفة حيّة من NVD", RED,
            askR(activity, status, out, "cve")));
        secs[0].addView(op(activity, "OP-08", "Wayback Archive", "أرشيف الصفحات التاريخية", SUB,
            askR(activity, status, out, "wayback")));
        secs[0].addView(op(activity, "OP-09", "Local Grid Scan", "واجهاتك ومنافس الشبكة المحلية", GOLD,
            runR(activity, status, out, "localnet")));

        // ── WEBINT ──
        secs[1] = section(activity, "WEBINT  ·  اختراق الويب", AMBER);
        secs[1].addView(op(activity, "OP-10", "Content Discovery", "كشف المسارات المخفية (ffuf-class)", AMBER,
            askR(activity, status, out, "dirbrute")));
        secs[1].addView(op(activity, "OP-11", "Server Audit", "فحص خادم شامل (Nikto-class)", AMBER,
            askR(activity, status, out, "nikto")));
        secs[1].addView(op(activity, "OP-12", "Template Exploit Scan", "قوالب ثغرات (Nuclei-class)", RED,
            askR(activity, status, out, "nuclei")));
        secs[1].addView(op(activity, "OP-13", "Header + Tech Print", "بصمة الخادم والتقنيات", CYAN,
            askR(activity, status, out, "headers")));
        secs[1].addView(op(activity, "OP-14", "TLS Certificate", "شهادة الأمان والصلاحية", GREEN,
            askR(activity, status, out, "tls")));
        secs[1].addView(op(activity, "OP-15", "Admin Panel Hunter", "صيد لوحات الإدارة", VIOLET,
            askR(activity, status, out, "admin")));
        secs[1].addView(op(activity, "OP-16", "Sensitive Files", "ملفات .git / .env / نسخ احتياطية", RED,
            askR(activity, status, out, "sfiles")));
        secs[1].addView(op(activity, "OP-17", "SQL Injection Detect", "كشف أخطاء SQL (بدون استخراج)", 0xFFFFB74D,
            askR(activity, status, out, "sqli")));
        secs[1].addView(op(activity, "OP-18", "XSS Reflection", "كشف انعكاس XSS", RED,
            askR(activity, status, out, "xss")));
        secs[1].addView(op(activity, "OP-19", "Redirect / CORS / CRLF", "تهيئات خاطئة حرجة", AMBER,
            askR(activity, status, out, "miscweb")));
        secs[1].addView(op(activity, "OP-20", "WordPress Audit", "مستخدمين وإضافات وثغرات", GREEN,
            askR(activity, status, out, "wpscan")));
        secs[1].addView(op(activity, "OP-21", "robots / security.txt", "ملفات إرشاد وسياسة أمن", SUB,
            askR(activity, status, out, "robots")));
        secs[1].addView(op(activity, "OP-22", "Default Credentials", "تسجيل دخول افتراضي", RED,
            askR(activity, status, out, "defcreds")));
        secs[1].addView(op(activity, "OP-23", "HTTP Repeater", "إرسال وتحليل طلبات يدوياً", CYAN,
            repeaterR(activity, status, out)));

        // ── DEVINT ──
        secs[2] = section(activity, "DEVINT  ·  جهاز وإشارة", VIOLET);
        secs[2].addView(op(activity, "OP-24", "WiFi Sweep", "مسح شبكات لاسلكية حيّ", VIOLET,
            runR(activity, status, out, "wifiscan")));
        secs[2].addView(op(activity, "OP-25", "WiFi Security Audit", "تحليل أمان الشبكة الحالية", AMBER,
            runR(activity, status, out, "wifiaudit")));
        secs[2].addView(op(activity, "OP-26", "BLE Scanner", "كشف أجهزة بلوتوث منخفض الطاقة", CYAN,
            runR(activity, status, out, "blescan")));
        secs[2].addView(op(activity, "OP-27", "Device Fingerprint", "بصمة الجهاز والعتاد", GOLD,
            runR(activity, status, out, "device")));
        secs[2].addView(op(activity, "OP-28", "Apps Inventory", "جرد التطبيقات المثبّتة", SUB,
            runR(activity, status, out, "apps")));
        secs[2].addView(op(activity, "OP-29", "Network Interfaces", "واجهات الشبكة والمسارات", CYAN,
            runR(activity, status, out, "ifaces")));

        // ── CYBINT ──
        secs[3] = section(activity, "CYBINT  ·  تشفير وتجزيئ", GREEN);
        secs[3].addView(op(activity, "OP-30", "Hash Intel", "تحديد / حساب / كسر التجزئات", VIOLET,
            hashR(activity, status, out)));
        secs[3].addView(op(activity, "OP-31", "Hash Calculator", "MD5 / SHA / CRC32 / HMAC", GOLD,
            askR(activity, status, out, "hashcalc")));
        secs[3].addView(op(activity, "OP-32", "Hash Crack", "كسر بقوائم وقواعد مدمجة", RED,
            askR(activity, status, out, "hashcrack")));
        secs[3].addView(op(activity, "OP-33", "Password Forge", "توليد وقياس قوة كلمات المرور", GREEN,
            askR(activity, status, out, "password")));
        secs[3].addView(op(activity, "OP-34", "Codec Bay", "B64 · URL · HEX · ROT13 · HTML", CYAN,
            askR(activity, status, out, "codec")));
        secs[3].addView(op(activity, "OP-35", "AES / HMAC / JWT", "تشفير وتوقيع وتحليل JWT", AMBER,
            askR(activity, status, out, "aestool")));
        secs[3].addView(op(activity, "OP-36", "Pwned Password Check", "فحص HIBP k-anonymity", RED,
            askR(activity, status, out, "hibp")));

        // ── OSINT ──
        secs[4] = section(activity, "OSINT  ·  استخبارات مفتوحة", CYAN);
        secs[4].addView(op(activity, "OP-37", "Email Trace", "النطاق + MX + بصمة gravatar", CYAN,
            askR(activity, status, out, "email")));
        secs[4].addView(op(activity, "OP-38", "Username Hunter", "تتبّع اسم المستخدم على مواقع", GOLD,
            askR(activity, status, out, "username")));
        secs[4].addView(op(activity, "OP-39", "Phone Intel", "تحديد الدولة والصيغة", AMBER,
            askR(activity, status, out, "phone")));
        secs[4].addView(op(activity, "OP-40", "Dork Constructor", "محركات بحث وGitHub dorks", SUB,
            askR(activity, status, out, "dork")));

        // ── COMMAND ──
        secs[5] = section(activity, "COMMAND  ·  قيادة", GOLD);
        secs[5].addView(opBig(activity, "★ FULL RECON", "عملية استطلاع شاملة — كل الفحوص تلقائياً", GOLD,
            askR(activity, status, out, "fullrecon")));
        secs[5].addView(opBig(activity, "📤 LAN SHARE", "إرسال صفحة التنزيل عبر شبكة الراوتر إلى جهاز مكتشف", CYAN,
            new Runnable() {
                @Override public void run() { LanShare.open(activity); }
            }));
        secs[5].addView(opBig(activity, "◉ PRO TOOL ARCHIVES", "دليل الأدوات الاحترافية الكامل (بدون نقصان)", GREEN,
            guidesR(activity, out, status)));

        for (int i = 0; i < 6; i++) board.addView(secs[i]);
        boardScroll.addView(board);
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(-1, 0, 1.6f);
        col.addView(boardScroll, blp);

        // التبويب الأول مفعّل افتراضياً
        tabViews[0].performClick();

        new AlertDialog.Builder(activity)
                .setView(col)
                .setNegativeButton("✕ إغلاق القناة", null)
                .show();
    }

    /** حاوية قسم: فاصلعنوان + عملياته — تُظهر/تُخفى بالتبويب. */
    static LinearLayout section(Activity a, String title, int color, View... ops) {
        LinearLayout sec = new LinearLayout(a);
        sec.setOrientation(LinearLayout.VERTICAL);
        sec.addView(divider(a, title, color));
        for (View v : ops) sec.addView(v);
        return sec;
    }

    // ── components ──────────────────────────────────────────────────
    static TextView chip(Activity a, String text, int color) {
        TextView t = new TextView(a);
        t.setText(" " + text + " ");
        t.setTextSize(8.5f);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(color);
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(a, 3));
        g.setColor(STAMP);
        g.setStroke(dp(a, 1), color);
        t.setBackground(g);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
        lp.rightMargin = dp(a, 6);
        t.setLayoutParams(lp);
        return t;
    }

    static LinearLayout stat(Activity a, String num, String cap, int accent) {
        LinearLayout card = new LinearLayout(a);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER);
        card.setPadding(dp(a, 8), dp(a, 12), dp(a, 8), dp(a, 10));
        stroke(a, card, accent, PANEL, 6f, 1.5f);
        TextView n = new TextView(a);
        n.setText(num);
        n.setTextSize(20f);
        n.setTypeface(Typeface.DEFAULT_BOLD);
        n.setTextColor(accent);
        n.setGravity(Gravity.CENTER);
        card.addView(n);
        TextView c = new TextView(a);
        c.setText(cap);
        c.setTextSize(8f);
        c.setTypeface(Typeface.DEFAULT_BOLD);
        c.setTextColor(SUB);
        c.setLetterSpacing(0.12f);
        c.setGravity(Gravity.CENTER);
        card.addView(c);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1f);
        lp.setMargins(dp(a, 4), 0, dp(a, 4), 0);
        card.setLayoutParams(lp);
        return card;
    }

    static View divider(Activity a, String title, int color) {
        LinearLayout row = new LinearLayout(a);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(a, 2), dp(a, 18), dp(a, 2), dp(a, 8));

        TextView t = new TextView(a);
        t.setText(" " + title + " ");
        t.setTextSize(10.5f);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(0xFF050506);
        fill(a, t, color, 4f);
        row.addView(t);

        View line = new View(a);
        line.setBackgroundColor(LINE_H);
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(0, dp(a, 1));
        llp.leftMargin = dp(a, 10);
        llp.weight = 1;
        line.setLayoutParams(llp);
        row.addView(line);

        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(-1, -2);
        rlp.topMargin = dp(a, 8);
        row.setLayoutParams(rlp);
        return row;
    }

    /** Professional operation card: code · title · subtitle · execute */
    static View op(Activity a, final String code, String title, String sub, int accent, final Runnable r) {
        LinearLayout card = new LinearLayout(a);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setPadding(dp(a, 12), dp(a, 10), dp(a, 12), dp(a, 10));
        stroke(a, card, LINE_H, PANEL, 12f, 1.5f);
        card.setClickable(true);

        // شريط لوني جانبي (يظهر بالكامل)
        View bar = new View(a);
        fill(a, bar, accent, 2f);
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(dp(a, 4), 0, 1f);
        blp.rightMargin = dp(a, 12);
        bar.setLayoutParams(blp);
        card.addView(bar);

        LinearLayout mid = new LinearLayout(a);
        mid.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams mlp = new LinearLayout.LayoutParams(0, -2, 1f);
        mid.setLayoutParams(mlp);

        LinearLayout top = new LinearLayout(a);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);

        // شارة رمز العملية — واضحة ومقروءة
        TextView codeT = new TextView(a);
        codeT.setText(" " + code + " ");
        codeT.setTextSize(9.5f);
        codeT.setTypeface(Typeface.DEFAULT_BOLD);
        codeT.setTextColor(accent);
        codeT.setLetterSpacing(0.08f);
        GradientDrawable badgeBg = new GradientDrawable();
        badgeBg.setCornerRadius(dp(a, 6));
        badgeBg.setColor(0x33000000 | (accent & 0xFFFFFF));
        codeT.setBackground(badgeBg);
        codeT.setPadding(dp(a, 7), dp(a, 3), dp(a, 7), dp(a, 3));
        top.addView(codeT);

        // العنوان — بمسافة صحيحة عن الشارة (RTL آمن)
        TextView titleT = new TextView(a);
        titleT.setText(title);
        titleT.setTextSize(13.5f);
        titleT.setTypeface(Typeface.DEFAULT_BOLD);
        titleT.setTextColor(TEXT);
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(-2, -2);
        tlp.setMarginStart(dp(a, 8));
        titleT.setLayoutParams(tlp);
        top.addView(titleT);
        mid.addView(top);

        TextView subT = new TextView(a);
        subT.setText(sub);
        subT.setTextSize(10f);
        subT.setTextColor(SUB);
        subT.setPadding(0, dp(a, 3), 0, 0);
        mid.addView(subT);
        card.addView(mid);

        // زر التشغيل — حبة صلبة بلونة المميّز (واضحة جداً)
        TextView run = new TextView(a);
        run.setText("▶");
        run.setTextSize(14f);
        run.setTypeface(Typeface.DEFAULT_BOLD);
        run.setTextColor(0xFF050506);
        GradientDrawable rg = new GradientDrawable();
        rg.setCornerRadius(dp(a, 9));
        rg.setColor(accent);
        run.setBackground(rg);
        run.setGravity(Gravity.CENTER);
        run.setPadding(dp(a, 13), dp(a, 8), dp(a, 13), dp(a, 8));
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(-2, -2);
        rlp.setMarginStart(dp(a, 8));
        run.setLayoutParams(rlp);
        card.addView(run);

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(a, 6);
        card.setLayoutParams(lp);

        card.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { r.run(); }
        });
        return card;
    }

    static View opBig(Activity a, String title, String sub, int accent, final Runnable r) {
        LinearLayout card = new LinearLayout(a);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(a, 16), dp(a, 14), dp(a, 16), dp(a, 14));
        stroke(a, card, accent, PANEL2, 12f, 2f);

        TextView t = new TextView(a);
        t.setText(title);
        t.setTextSize(15f);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(accent);
        t.setLetterSpacing(0.06f);
        card.addView(t);

        TextView s = new TextView(a);
        s.setText(sub);
        s.setTextSize(11f);
        s.setTextColor(TEXT);
        s.setPadding(0, dp(a, 5), 0, 0);
        card.addView(s);

        // زر واضح بعرض كامل
        TextView btn = new TextView(a);
        btn.setText("▶  تشغيل");
        btn.setTextSize(12.5f);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setTextColor(0xFF050506);
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(a, 10));
        g.setColor(accent);
        btn.setBackground(g);
        btn.setGravity(Gravity.CENTER);
        btn.setPadding(0, dp(a, 10), 0, dp(a, 10));
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(-1, -2);
        blp.topMargin = dp(a, 10);
        btn.setLayoutParams(blp);
        card.addView(btn);

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(a, 10);
        card.setLayoutParams(lp);

        card.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { r.run(); }
        });
        return card;
    }

    // ── runnables ───────────────────────────────────────────────────
    static Runnable askR(final Activity a, final TextView status, final TextView out, final String mode) {
        return new Runnable() {
            @Override public void run() { ask(a, mode, status, out, mode); }
        };
    }

    static Runnable runR(final Activity a, final TextView status, final TextView out, final String mode) {
        return new Runnable() {
            @Override public void run() { runTool(a, mode, "", status, out); }
        };
    }

    static Runnable hashR(final Activity a, final TextView status, final TextView out) {
        return new Runnable() {
            @Override public void run() { askHash(a, status, out); }
        };
    }

    static Runnable repeaterR(final Activity a, final TextView status, final TextView out) {
        return new Runnable() {
            @Override public void run() { askRepeater(a, status, out); }
        };
    }

    static Runnable guidesR(final Activity a, final TextView out, final TextView status) {
        return new Runnable() {
            @Override public void run() { ProGuides.show(a, out, status); }
        };
    }

    // ── dialogs (mission briefing style) ────────────────────────────
    static void ask(final Activity a, final String title,
                    final TextView status, final TextView out, final String mode) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 20), dp(a, 16), dp(a, 20), dp(a, 10));
        col.setBackgroundColor(BG);

        TextView cls = new TextView(a);
        cls.setText("▰ CLASSIFIED BRIEFING ▰");
        cls.setTextSize(9f);
        cls.setTypeface(Typeface.DEFAULT_BOLD);
        cls.setTextColor(GOLD);
        cls.setLetterSpacing(0.2f);
        cls.setGravity(Gravity.CENTER);
        col.addView(cls);

        TextView h = new TextView(a);
        h.setText(title);
        h.setTextSize(16f);
        h.setTypeface(Typeface.DEFAULT_BOLD);
        h.setTextColor(TEXT);
        h.setPadding(0, dp(a, 12), 0, 0);
        col.addView(h);

        TextView hint = new TextView(a);
        hint.setText("الهدف المطلوب:\n• domain.com  ·  IP  ·  URL كاملة\n• اتركه فارغاً لاستخدام الهدف الافتراضي");
        hint.setTextSize(11.5f);
        hint.setTextColor(SUB);
        hint.setPadding(0, dp(a, 10), 0, dp(a, 6));
        col.addView(hint);

        final EditText input = new EditText(a);
        input.setHint("example.com  أو  192.168.1.1  أو  https://site.com/path");
        input.setHintTextColor(DIM);
        input.setTextColor(TEXT);
        input.setSingleLine(true);
        input.setTextSize(13f);
        input.setTypeface(Typeface.MONOSPACE);
        stroke(a, input, LINE_H, BOX, 4f, 1.5f);
        input.setPadding(dp(a, 12), dp(a, 10), dp(a, 12), dp(a, 10));
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(-1, -2);
        ilp.bottomMargin = dp(a, 6);
        input.setLayoutParams(ilp);
        col.addView(input);

        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("▶ تنفيذ العملية", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        String t = input.getText().toString().trim();
                        if (t.isEmpty()) t = defaultTarget();
                        runTool(a, mode, t, status, out);
                    }
                })
                .setNegativeButton("Abort", null)
                .show();
    }

    static void askHash(final Activity a, final TextView status, final TextView out) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 20), dp(a, 16), dp(a, 20), dp(a, 10));
        col.setBackgroundColor(BG);

        TextView cls = new TextView(a);
        cls.setText("▰ CRYPTO LAB ▰");
        cls.setTextSize(9f);
        cls.setTypeface(Typeface.DEFAULT_BOLD);
        cls.setTextColor(VIOLET);
        cls.setLetterSpacing(0.2f);
        cls.setGravity(Gravity.CENTER);
        col.addView(cls);

        TextView h = new TextView(a);
        h.setText("Hash Intel — حدّد · احسب · اكسر");
        h.setTextSize(15f);
        h.setTypeface(Typeface.DEFAULT_BOLD);
        h.setTextColor(TEXT);
        h.setPadding(0, dp(a, 12), 0, dp(a, 6));
        col.addView(h);

        TextView hint = new TextView(a);
        hint.setText("• الصق تجزئة hex (MD5/SHA1/SHA256) للتحديد والكسر\n• أو أي نص لحساب كل التجزئات منه");
        hint.setTextSize(11f);
        hint.setTextColor(SUB);
        col.addView(hint);

        final EditText input = new EditText(a);
        input.setHint("5f4dcc3b5aa765d61d8327deb882cf99");
        input.setHintTextColor(DIM);
        input.setTextColor(TEXT);
        input.setSingleLine(true);
        input.setTypeface(Typeface.MONOSPACE);
        stroke(a, input, LINE_H, BOX, 4f, 1.5f);
        input.setPadding(dp(a, 12), dp(a, 10), dp(a, 12), dp(a, 10));
        col.addView(input);

        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("▶ Analyze", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        String t = input.getText().toString().trim();
                        if (!t.isEmpty()) runTool(a, "hashtool", t, status, out);
                    }
                })
                .setNegativeButton("Abort", null)
                .show();
    }

    static void askRepeater(final Activity a, final TextView status, final TextView out) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 20), dp(a, 16), dp(a, 20), dp(a, 10));
        col.setBackgroundColor(BG);

        TextView cls = new TextView(a);
        cls.setText("▰ REPEATER CHANNEL ▰");
        cls.setTextSize(9f);
        cls.setTypeface(Typeface.DEFAULT_BOLD);
        cls.setTextColor(CYAN);
        cls.setLetterSpacing(0.2f);
        cls.setGravity(Gravity.CENTER);
        col.addView(cls);

        TextView h = new TextView(a);
        h.setText("HTTP Repeater");
        h.setTextSize(15f);
        h.setTypeface(Typeface.DEFAULT_BOLD);
        h.setTextColor(TEXT);
        h.setPadding(0, dp(a, 12), 0, dp(a, 6));
        col.addView(h);

        final EditText urlIn = new EditText(a);
        urlIn.setHint("https://target.com/api/endpoint");
        urlIn.setHintTextColor(DIM);
        urlIn.setTextColor(TEXT);
        urlIn.setSingleLine(true);
        urlIn.setTypeface(Typeface.MONOSPACE);
        stroke(a, urlIn, LINE_H, BOX, 4f, 1.5f);
        urlIn.setPadding(dp(a, 12), dp(a, 10), dp(a, 12), dp(a, 10));
        col.addView(urlIn);

        TextView or = new TextView(a);
        or.setText("body (اختياري — يرسل POST):");
        or.setTextSize(10.5f);
        or.setTextColor(SUB);
        or.setPadding(0, dp(a, 10), 0, dp(a, 4));
        col.addView(or);

        final EditText bodyIn = new EditText(a);
        bodyIn.setHint("key=value&key2=value2");
        bodyIn.setHintTextColor(DIM);
        bodyIn.setTextColor(TEXT);
        bodyIn.setTypeface(Typeface.MONOSPACE);
        stroke(a, bodyIn, LINE_H, BOX, 4f, 1.5f);
        bodyIn.setPadding(dp(a, 12), dp(a, 10), dp(a, 12), dp(a, 10));
        col.addView(bodyIn);

        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("▶ Send", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        String u = urlIn.getText().toString().trim();
                        String b = bodyIn.getText().toString();
                        if (!u.isEmpty()) runTool(a, "repeater", u + "\n" + b, status, out);
                    }
                })
                .setNegativeButton("Abort", null)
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
        post(a, status, "▸ EXEC  " + mode.toUpperCase(Locale.US) + "  …  channel open");
        post(a, out, "\n┌── OP " + mode.toUpperCase(Locale.US) +
                (target.isEmpty() ? "" : "  ·  " + target) + " ──\n");
        new Thread(new Runnable() {
            @Override public void run() {
                String r;
                try {
                    r = dispatch(mode, target);
                } catch (Throwable t) {
                    r = "✗ FAULT: " + t;
                }
                final String fr = r;
                post(a, out, fr + "\n└── COMPLETE ──\n");
                post(a, status, "✓ DONE  " + mode + "  ·  report in intel feed");
            }
        }, "op-" + mode).start();
    }

    static String dispatch(String mode, String target) throws Exception {
        if ("ports".equals(mode))       return Tnets.portScan(target);
        if ("dns".equals(mode))         return Tnets.dnsLookup(target);
        if ("trace".equals(mode))       return Tnets.traceroute(target);
        if ("subdomains".equals(mode))  return Tosint.subdomains(target);
        if ("shodan".equals(mode))      return Tosint.shodan(target);
        if ("geo".equals(mode))         return Tosint.geoRdap(target);
        if ("cve".equals(mode))         return Tosint.cve(target);
        if ("wayback".equals(mode))     return Tosint.wayback(target);
        if ("localnet".equals(mode))    return Tnets.localNet();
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
        if ("wifiscan".equals(mode))    return Tdevice.wifiScan();
        if ("wifiaudit".equals(mode))   return Tdevice.wifiAudit();
        if ("blescan".equals(mode))     return Tdevice.bleScan();
        if ("device".equals(mode))      return Tdevice.deviceInfo();
        if ("apps".equals(mode))        return Tdevice.apps();
        if ("ifaces".equals(mode))      return Tdevice.ifaces();
        if ("hashtool".equals(mode))    return Tcrypto.hashTool(target);
        if ("hashcalc".equals(mode))    return Tcrypto.hashCalc(target);
        if ("hashcrack".equals(mode))   return Tcrypto.hashCrack(target);
        if ("password".equals(mode))    return Tcrypto.password(target);
        if ("codec".equals(mode))       return Tcrypto.codec(target);
        if ("aestool".equals(mode))     return Tcrypto.aesTool(target);
        if ("hibp".equals(mode))        return Tcrypto.hibp(target);
        if ("email".equals(mode))       return Tosint.email(target);
        if ("username".equals(mode))    return Tosint.username(target);
        if ("phone".equals(mode))       return Tosint.phone(target);
        if ("dork".equals(mode))        return Tosint.dork(target);
        if ("fullrecon".equals(mode))   return fullRecon(target);
        return "? unknown OP code: " + mode;
    }

    static String fullRecon(String target) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("★★★ FULL RECON · ").append(target).append(" ★★★\n\n");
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
            @Override public void run() { tv.append(s); }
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

    static String httpGet(String url, int timeout) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(timeout);
        c.setReadTimeout(timeout);
        c.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android 13) NetOps-BlackOps/3.16");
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
            c.setRequestProperty("User-Agent", "Mozilla/5.0 NetOps-BlackOps");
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
