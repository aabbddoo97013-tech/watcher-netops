package com.ownkit.netops;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * ProSuite — professional web-app testing pack for NetOps.
 *
 * Embedded (runs on device):
 *   1. Content Discovery  — ffuf/Gobuster-class path brute
 *   2. Web Audit          — Nikto-class dangerous file / method / leak checks
 *   3. Template Scan      — Nuclei-class detection rules (misconfig + known CVE probes)
 *   4. WordPress Audit    — WPScan-class user / theme / plugin / xmlrpc enumeration
 *   5. SQL Error Detect   — error-based SQLi *detection* (no data extraction)
 *   6. Hash Identifier    — hash-identifier-class type recognition
 *   7. HTTP Repeater      — Burp Repeater-class manual request sender
 *   8. Pro Tool Guide     — how to run Metasploit / BloodHound / Ghidra / Mimikatz /
 *                            Hashcat / John / LinPEAS / ZAP in Kali or Termux
 *
 * Detection & recon only. No exploit payloads, no credential theft, no post-exploitation.
 */
public final class ProSuite {

    static final int BG = 0xFF101418;
    static final int PANEL = 0xFF1A2129;
    static final int TEXT = 0xFFE8EDF2;
    static final int SUB = 0xFF8FA3B8;
    static final int OUT = 0xFF9FD4FF;
    static final int GREEN = 0xFF63C174;
    static final int AMBER = 0xFFE0A458;
    static final int RED = 0xFFE06C6C;
    static final int ACCENT = 0xFF4FC3F7;
    static final int LINE = 0xFF2A3542;
    static final int BOX = 0xFF0D1218;

    private ProSuite() {
    }

    // ------------------------------------------------------------------ ui
    public static Button inject(final Activity activity, LinearLayout root, int color, int marginDp) {
        try {
            Button b = new Button(activity);
            b.setText(" professional  أدوات المحترفين");
            b.setAllCaps(false);
            b.setTextColor(Color.WHITE);
            b.setTextSize(13f);
            GradientDrawable g = new GradientDrawable();
            g.setCornerRadius(18f);
            g.setColor(color == 0 ? 0xFF0D3A4A : color);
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
        col.addView(header(activity, "professional", "أدوات المحترفين", ACCENT));

        final TextView status = new TextView(activity);
        status.setTextColor(SUB);
        status.setTextSize(11f);
        status.setPadding(dp(activity, 16), dp(activity, 4), dp(activity, 16), dp(activity, 4));
        status.setText("فحص واكتشاف — للاستخدام على أجهزتك وشبكتك المصرّح باختبارها.");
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

        grid.addView(tool(activity, "📂 Content Discovery (ffuf/Gobuster)", ACCENT, new Runnable() {
            @Override public void run() {
                askTarget(activity, "كشف المسارات", status, out, "dirbrute");
            }
        }));
        grid.addView(tool(activity, "🕵️ Web Audit (Nikto-class)", AMBER, new Runnable() {
            @Override public void run() {
                askTarget(activity, "فحص الويب الشامل", status, out, "nikto");
            }
        }));
        grid.addView(tool(activity, "💉 Template Scan (Nuclei-class)", RED, new Runnable() {
            @Override public void run() {
                askTarget(activity, "فحص القوالب", status, out, "nuclei");
            }
        }));
        grid.addView(tool(activity, ".wordpress WPScan-class", GREEN, new Runnable() {
            @Override public void run() {
                askTarget(activity, "فحص ووردبريس", status, out, "wpscan");
            }
        }));
        grid.addView(tool(activity, "🟠 SQL Error Detect (error-based)", 0xFFFFB74D, new Runnable() {
            @Override public void run() {
                askTarget(activity, "كشف أخطاء SQL", status, out, "sqli");
            }
        }));
        grid.addView(tool(activity, "#️⃣ Hash Identifier", 0xFFBA68C8, new Runnable() {
            @Override public void run() {
                askHash(activity, status, out);
            }
        }));
        grid.addView(tool(activity, "🔁 HTTP Repeater (Burp-class)", 0xFF4DD0E1, new Runnable() {
            @Override public void run() {
                askRepeater(activity, status, out);
            }
        }));
        grid.addView(tool(activity, "📖 دليل أدوات Kali / Termux", SUB, new Runnable() {
            @Override public void run() {
                showGuide(activity, out, status);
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
        b.setTextColor(Color.WHITE);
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
        input.setHint("IP أو مضيف أو URL (192.168.1.10 / example.com)");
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
                        if (!t.isEmpty()) runTool(a, mode, t, status, out);
                    }
                })
                .setNegativeButton("إلغاء", null)
                .show();
    }

    static void askHash(final Activity a, final TextView status, final TextView out) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 16), dp(a, 8), dp(a, 16), dp(a, 8));
        col.addView(header(a, "#️⃣", "معرفة نوع التجزئة", 0xFFBA68C8));
        final EditText input = new EditText(a);
        input.setHint("التجزئة (hash) — md5 / sha1 / sha256 / bcrypt…");
        input.setSingleLine(true);
        input.setTextColor(TEXT);
        input.setHintTextColor(SUB);
        col.addView(input);
        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("حلّل", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        String h = input.getText().toString().trim();
                        if (!h.isEmpty()) {
                            final String r = identifyHash(h);
                            post(a, out, "\n" + r + "\n");
                            post(a, status, "✓ حُلّلت التجزئة");
                        }
                    }
                })
                .setNegativeButton("إلغاء", null)
                .show();
    }

    static void askRepeater(final Activity a, final TextView status, final TextView out) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(a, 16), dp(a, 8), dp(a, 16), dp(a, 8));
        col.addView(header(a, "🔁", "HTTP Repeater", 0xFF4DD0E1));
        TextView hint = new TextView(a);
        hint.setText("الصق الطلب كاملاً (Request raw):\nGET / HTTP/1.1\nHost: target\n…");
        hint.setTextColor(SUB);
        hint.setTextSize(11f);
        col.addView(hint);
        final EditText input = new EditText(a);
        input.setHint("GET / HTTP/1.1\\r\\nHost: example.com\\r\\n\\r\\n");
        input.setMinLines(6);
        input.setTextColor(TEXT);
        input.setHintTextColor(SUB);
        input.setTypeface(Typeface.MONOSPACE);
        col.addView(input);
        new AlertDialog.Builder(a)
                .setView(col)
                .setPositiveButton("أرسل", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        final String raw = input.getText().toString();
                        if (raw.trim().isEmpty()) return;
                        post(a, status, "… يرسل الطلب");
                        new Thread(new Runnable() {
                            @Override public void run() {
                                final String r = sendRaw(raw);
                                post(a, out, "\n" + r + "\n");
                                post(a, status, "✓ انتهى الإرسال");
                            }
                        }, "ps-rep").start();
                    }
                })
                .setNegativeButton("إلغاء", null)
                .show();
    }

    static String defaultTarget() {
        try {
            Socket s = new Socket();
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

    static void post(final Activity a, final TextView tv, final String s) {
        a.runOnUiThread(new Runnable() {
            @Override public void run() {
                tv.append(s);
            }
        });
    }

    // ------------------------------------------------------------- dispatch
    static void runTool(final Activity a, final String mode, final String target,
                        final TextView status, final TextView out) {
        post(a, out, "\n══ " + mode.toUpperCase(Locale.US) + " · " + target + " ══\n");
        post(a, status, "… يعمل");
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    String r;
                    if ("dirbrute".equals(mode)) r = contentDiscovery(target);
                    else if ("nikto".equals(mode)) r = webAudit(target);
                    else if ("nuclei".equals(mode)) r = templateScan(target);
                    else if ("wpscan".equals(mode)) r = wpAudit(target);
                    else if ("sqli".equals(mode)) r = sqliDetect(target);
                    else r = "? unknown tool";
                    post(a, out, r + "\n");
                    post(a, status, "✓ انتهى " + mode);
                } catch (Throwable t) {
                    post(a, out, "\n[!] " + t + "\n");
                    post(a, status, "✗ " + t.getClass().getSimpleName());
                }
            }
        }, "ps-" + mode).start();
    }

    // ------------------------------------------------------------ target url
    static String[] splitTarget(String t) {
        t = t.trim();
        boolean https = false;
        String hostPort = t;
        String path = "/";
        if (t.startsWith("https://")) {
            https = true;
            hostPort = t.substring(8);
        } else if (t.startsWith("http://")) {
            hostPort = t.substring(7);
        }
        int slash = hostPort.indexOf('/');
        if (slash >= 0) {
            path = hostPort.substring(slash);
            hostPort = hostPort.substring(0, slash);
        }
        String host = hostPort;
        int port = https ? 443 : 80;
        int colon = hostPort.lastIndexOf(':');
        if (colon > 0 && hostPort.substring(colon + 1).matches("\\d+")) {
            port = Integer.parseInt(hostPort.substring(colon + 1));
            host = hostPort.substring(0, colon);
        }
        String ip = resolve(host);
        if (ip == null) ip = host;
        return new String[]{ip, String.valueOf(port), https ? "1" : "0", host, path};
    }

    static String resolve(String host) {
        try {
            return java.net.InetAddress.getByName(host).getHostAddress();
        } catch (Throwable t) {
            return null;
        }
    }

    static HttpURLConnection open(String ip, int port, boolean https, String path)
            throws Exception {
        URL u = new URL((https ? "https" : "http") + "://" + ip + ":" + port + path);
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        c.setConnectTimeout(3000);
        c.setReadTimeout(5000);
        c.setRequestProperty("User-Agent", "NetOps-ProSuite/1.0");
        c.setRequestProperty("Accept", "*/*");
        c.setInstanceFollowRedirects(false);
        return c;
    }

    static int httpCode(String ip, int port, boolean https, String path) {
        try {
            HttpURLConnection c = open(ip, port, https, path);
            int code = c.getResponseCode();
            c.disconnect();
            return code;
        } catch (Throwable t) {
            return -1;
        }
    }

    static String httpBody(String ip, int port, boolean https, String path, int max) {
        try {
            HttpURLConnection c = open(ip, port, https, path);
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

    static String[] httpHeaders(String ip, int port, boolean https, String path) {
        try {
            HttpURLConnection c = open(ip, port, https, path);
            List<String> out = new ArrayList<String>();
            for (java.util.Map.Entry<String, List<String>> e : c.getHeaderFields().entrySet()) {
                if (e.getKey() == null) continue;
                for (String v : e.getValue()) out.add(e.getKey() + ": " + v);
            }
            int code = c.getResponseCode();
            c.disconnect();
            out.add(0, "HTTP " + code);
            return out.toArray(new String[0]);
        } catch (Throwable t) {
            return null;
        }
    }

    static String hdr(String[] hdrs, String name) {
        if (hdrs == null) return null;
        for (String h : hdrs) {
            int i = h.indexOf(':');
            if (i < 0) continue;
            if (h.substring(0, i).trim().equalsIgnoreCase(name)) {
                return h.substring(i + 1).trim();
            }
        }
        return null;
    }

    static String clip(String s, int n) {
        if (s == null) return "";
        s = s.replace('\r', ' ').replace('\n', ' ').trim();
        return s.length() > n ? s.substring(0, n) + "…" : s;
    }

    static boolean connect(String ip, int port, int timeout) {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress(ip, port), timeout);
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            try { s.close(); } catch (Throwable ignored) {}
        }
    }

    // ============================================== 1 CONTENT DISCOVERY
    static final String[] DIR_WORDLIST = {
            "admin", "administrator", "login", "logout", "signin", "signup", "register",
            "dashboard", "panel", "console", "manager", "backend", "control",
            "api", "api/v1", "api/v2", "api/docs", "graphql", "graphiql", "swagger",
            "swagger-ui", "swagger.json", "openapi.json", "api-docs", "v2/api-docs",
            "wp-admin", "wp-login.php", "wp-content", "wp-includes", "wp-json",
            "wordpress", "joomla", "drupal", "magento", "shop", "store", "cart",
            "backup", "backups", "bak", "old", "tmp", "temp", "test", "testing",
            "dev", "devel", "development", "staging", "stage", "demo", "sandbox",
            "config", "configs", "configuration", "conf", "settings", "env", ".env",
            ".env.local", ".env.backup", ".git", ".git/HEAD", ".git/config",
            ".svn", ".hg", ".DS_Store", ".htaccess", ".htpasswd", ".well-known",
            ".well-known/security.txt", ".well-known/openid-configuration",
            "robots.txt", "sitemap.xml", "sitemap_index.xml", "crossdomain.xml",
            "security.txt", "humans.txt", "ads.txt", "favicon.ico",
            "phpinfo.php", "info.php", "test.php", "i.php", "shell.php",
            "upload", "uploads", "files", "file", "media", "images", "img", "assets",
            "static", "public", "private", "data", "db", "database", "sql", "dump",
            "phpmyadmin", "pma", "myadmin", "adminer", "adminer.php",
            "server-status", "server-info", "status", "health", "metrics", "prometheus",
            "actuator", "actuator/health", "actuator/env", "actuator/mappings",
            "jolokia", "jmx-console", "manager/html", "host-manager/html",
            "console", "debug", "debugger", "trace", "_profiler", "phpmyadmin/",
            "elmah", "logs", "log", "error_log", "access.log", "error.log",
            "report", "reports", "analytics", "stats", "statistics",
            "mail", "webmail", "roundcube", "squirrelmail", "horde",
            "forum", "forums", "board", "boards", "community", "support", "help",
            "blog", "news", "articles", "docs", "documentation", "wiki", "kb",
            "search", "find", "query", "filter",
            "user", "users", "member", "members", "profile", "account", "accounts",
            "password", "passwd", "reset", "forgot", "recover", "forgot-password",
            "cart", "checkout", "order", "orders", "payment", "payments", "billing",
            "product", "products", "catalog", "category", "categories", "item",
            "contact", "about", "faq", "terms", "privacy", "legal",
            "feed", "rss", "atom", "json", "xml", "csv", "export", "import",
            "cron", "jobs", "queue", "worker", "task", "tasks",
            "docker", "Dockerfile", "docker-compose.yml", "kubernetes", "k8s",
            "jenkins", "gitlab", "github", "bitbucket", "ci", "cd",
            "solr", "elasticsearch", "kibana", "grafana", "kibana/app",
            "redis", "mongo", "mongodb", "mysql", "postgres", "phpmyadmin/index.php",
            "remote", "vpn", "gateway", "proxy", "cache",
            "old-site", "new", "v1", "v2", "v3", "beta", "alpha", "canary",
            "hidden", "secret", "private-area", "internal", "intranet",
            "cgi-bin", "cgi-bin/test-cgi", "cgi-bin/printenv",
            "shell", "cmd", "eval", "exec", "run", "terminal", "terminal/",
            "webshell", "c99", "r57", "wso", "b374k",
            "vendor", "node_modules", "composer.json", "package.json",
            "phpunit", "vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "solr/admin", "jmx-console/HtmlAdaptor",
            "plus", "dede", "data/backup", "include", "includes",
            "templates", "themes", "modules", "plugins", "extensions",
            "etc/passwd", "proc/self/environ",
            "report.html", "test.html", "info.html", "index.html.bak",
            "web.config", "applicationhost.config", "global.asax",
            "elmah.axd", "trace.axd", "webscripts",
            "_all_docs", "_cat/indices", "_cluster/health",
            "version", "version.json", "app-version", "buildinfo",
            "phpinfo", "opcache-status", "apc.php",
            "aws-metadata", "latest/meta-data/",
            "actuator/beans", "actuator/configprops", "actuator/heapdump",
            "jolokia/list", "invoker/JMXInvokerServlet",
            "manager/status", "host-manager",
            "sftp", "ftp", "ssh", "telnet",
            "owa", "ecp", "autodiscover", "Microsoft-Server-ActiveSync",
            "exchange", "ews", "oab",
            "owa/auth/logon.aspx", "ecp",
            "sitemap", "llms.txt",
            "graphql/console", "altair", "playground",
            "api/health", "api/status", "api/version", "api/config",
            "api/v1/users", "api/v1/admin", "api/internal",
            "debug/default/view", "debug/pprof/", "debug/vars",
            "console/login", "hawtio", "jolokia",
            "nacos", "sentinel", "xxl-job",
            "env", "proc", "info",
            "test-connect", "connecttest", "ncsi.txt",
            "php", "asp", "aspx", "jsp", "cgi",
            "plus/search", "plus/recommend",
            "editor", "fckeditor", "ckeditor", "tinymce",
            "filemanager", "elfinder", "kcfinder",
            "import.php", "export.php", "backup.sql", "dump.sql", "db.sql",
            "database.sql", "site.sql", "www.sql", "data.sql",
            "backup.zip", "backup.tar.gz", "site.zip", "www.zip", "html.zip",
            "wp-config.php.bak", "config.php.bak", "configuration.php.bak",
            "webdav", "dav", "svn", "git/webdav",
            "solr/collection1/admin", "jmx-console",
            "status?full", "server-status?auto",
            "hidden/secret", "private/backup",
            "phpmyadmin/setup", "pma/setup",
            "admin/login", "admin/index", "admin/dashboard",
            "administrator/index.php", "administrator/index.html",
            "backend/web", "backend/admin",
            "manage", "management", "moderator",
            "security", "audit", "scanner",
            "api/swagger", "api/redoc",
            "docs/api", "swagger/index.html",
            "monitor", "monitoring", "zabbix", "nagios", "cacti",
            "roundcube/", "squirrelmail/src/login.php",
            "webmail/src/login.php", "mail/src/login.php",
            "horde/imp", "ecwp",
            "phpsysinfo", "psip",
            "awstats", "webalizer", "usage",
            "my", "phpmyadmin/index", "mysql/admin",
            "postgres", "pgadmin", "adminer/adminer.php",
            "solr/admin/", "jmx-console/",
            "manager/host", "host-manager/html/",
            "invoker", "web-console", "web-console/",
            "status?full=true", "server-info?server",
            "j_security_check", "j_spring_security_check",
            "cas/login", "shibboleth", "simplesaml",
            "oauth/authorize", "oauth/token", "auth/realms",
            "keycloak", "realms/master",
            "actuator/metrics", "actuator/loggers",
            "env.json", "config.json", "settings.json",
            "phpinfo.php?info=1", "info.php?phpinfo=1",
            "test", "testing/phpunit", "phpunit/phpunit",
            "vendor/phpunit/phpunit/Util/PHP/eval-stdin.php",
            "laravel-filemanager", "file-manager",
            "storage/logs", "storage/app",
            "bootstrap/cache", "config/app.php",
            "wp-content/debug.log", "wp-config.php.save",
            "xmlrpc.php", "wp-json/wp/v2/users",
            "xmlrpc.php?rsd", "wlwmanifest.xml",
            "readme.html", "license.txt", "readme.txt",
            "wp-content/uploads", "wp-content/backup",
            "wp-content/plugins", "wp-content/themes",
            "wp-includes/js", "wp-admin/admin-ajax.php",
            "cgi-bin/test-cgi", "cgi-bin/printenv",
            "cgi-bin/nph-test", "cgi-bin/count.cgi",
            "manual", "doc", "docs/", "documentation/",
            "server-status", "server-info",
            "balancer-manager", "server-manager",
            "jira", "confluence", "bamboo", "crowd",
            "sonarqube", "sonar", "nexus", "artifactory",
            "harbor", "registry", "v2/_catalog",
            "minio", "minio/login", "console/login",
            "kibana/app/kibana", "app/discover",
            "grafana/login", "grafana/d",
            "prometheus/graph", "prometheus/targets",
            "alertmanager", "thanos",
            "consul/ui", "nomad/ui", "vault/ui",
            "traefik", "portainer", "portainer/#/",
            "pgadmin4", "adminer.php?server=1",
            "webmin", "usermin", "virtualmin",
            "cpanel", "whm", "webmail.x",
            "plesk", "panel.x", "serverpanel",
            "roundcube/?_task=login", "mail365",
            "owa/", "ecp/", "oab/",
            "autodiscover/autodiscover.xml",
            "ews/exchange.asmx", "microsoft-server-activesync",
            "sip", "lyncdiscover", "meet",
            "teams", "skype", "webticket",
            "remote/ews", "rpc/rpcproxy",
            "oaa", "officescan", "scanmanager",
            "trendmicro", "safesync", "controlmanager",
            "kaspersky", "wsa", "wse",
            "symantec", "sepm", "sccm",
            "sophos", "utm", "cyberoam",
            "fortinet", "fortigate", "forticlient",
            "paloalto", "panorama", "globalprotect",
            "checkpoint", "smartconsole", "gaia",
            "mcafee", "epo", "trellix",
            "ibm", "qradar", "resilient",
            "arcsight", "smartconnector", "esp",
            "splunk", "splunkweb", "en-US",
            "qradar/Console", "ibm/login",
            "servicenow", "now/navpage",
            "remedy", "arssystem",
            "cherwell", "csmd",
            "jira/login", "confluence/login",
            "bamboo", "crowd/console",
            "stash", "bitbucket/login",
            "gerrit", "login/%23/%2F",
            "phabricator", "auth/login",
            "gitblit", "gitlist",
            "gogs", "gitea", "forgejo",
            "taiga", "weblate", "transifex",
            "redmine", "login",
            "mantisbt", "bugzilla", "show_bug",
            "otrs", "otrs/index.pl",
            "rt", "rt/NoAuth/login.html",
            "zimbra", "zimbraLogin",
            "sogo", "soGo", "ax",
            "mailman", "listinfo",
            "cyrus", "imap", "pop3",
            "ldap", "phpLDAPadmin", "plax",
            "freeipa", "ipa/ui", "ipa/login",
            "keycloak/admin", "realms/protocol",
            "dex/auth", "oauth2/auth",
            "authentik", "if/flow",
            "cas/logout", "openid",
            "saml", "sso", "saml2",
            "onelogin", "okta", "auth0",
            "ping", "idp", "adfs",
            "adfs/ls", "adfs/fs",
            "wia", "integrated",
            "kerberos", "kdc", "kadmin",
            "radius", "freeradius", "dalo",
            "tacacs", "ciscoacs",
            "nps", "ias", "networkpolicy",
            "jumpserver", "lina", "luna",
            "guacamole", "guacamole/",
            "remmina", "rdp", "vnc",
            "anydesk", "teamviewer", "ultraviewer",
            "logmein", "gotomypc",
            "screenconnect", "connectwise",
            "bomgar", "beyondtrust",
            "dameware", "dwr",
            "vncdotool", "tightvnc", "ultravnc",
            "rdesktop", "xfreerdp",
            "putty", "winscp", "filezilla",
            "termius", "juicessh", "serverauditor",
            "bounce", "proxychains", "redsocks",
            "shadowsocks", "v2ray", "xray", "trojan",
            "clash", "surge", "quantumult",
            "openvpn", "wireguard", "ipsec",
            "strongswan", "openswan", "libreswan",
            "pptp", "l2tp", "sstp", "ikev2",
            "tailscale", "zerotier", "netbird",
            "ngrok", "localtunnel", "cloudflared",
            "pagekite", "serveo", "bore",
            "sshuttle", "redsocks", "proxifier",
            "privoxy", "squid", "tinyproxy",
            "nginx-proxy", "haproxy", "varnish",
            "ats", "trafficserver", "envoy",
            "istio", "linkerd", "consul-connect",
            "kong", "apisix", "tyk", "gravitee",
            "wso2", "ballerina", "msf4j",
            "springboot", "actuator/heapdump",
            "jolokia/exec", "jolokia/read",
            "jmx-invoker", "web-console/invoker",
            "invoker/EJBInvokerServlet",
            "jboss-web", "admin-console",
            "host-manager", "manager/jmxproxy",
            "tomcat", "manager/status?server=true",
            "jetty", "context.html", "test.jsp",
            "weblogic", "console", "wls-wsat",
            "bea_wls_internal", "asyncResponseServlet",
            "uddiexplorer", "uddi",
            "wsdlservlet", "wsmm",
            "jrun", "jrunserver",
            "webSphere", "ibm/console",
            "was", "admin/authlogon",
            "openliberty", "dev/ui",
            "payara", "admin/management",
            "wildfly", "management",
            "undertow", "error",
            "thymeleaf", "fragment",
            "freemarker", "velocity",
            "struts", "webflow",
            "jsf", "javax.faces",
            "primefaces", "p:command",
            "gwt", "gwt-rpc",
            "backbone", "ember", "angular",
            "react", "vue", "svelte",
            "next", "nuxt", "gatsby",
            "astro", "remix", "solid",
            "sveltekit", "qwik", "marko",
            "jquery", "prototype", "mootools",
            "dojo", "yui", "extjs",
            "bootstrap", "foundation", "bulma",
            "tailwind", "material", "antd",
            "chakra", "mantine", "radix",
            "shadcn", "daisyui", "flowbite",
            "vuetify", "quasar", "element",
            "naive", "arco", "tdesign",
            "vant", "uniapp", "taro",
            "flutter", "react-native", "ionic",
            "cordova", "capacitor", "electron",
            "nw.js", "tauri", "cef",
            "phpmyadmin", "myadmin", "mysqladmin",
            "adminer", "sqlbuddy", "websql",
            "rapid", "rapid7", "nexpose",
            "nessus", "tenable", "securitycenter",
            "openvas", "gvm", "gvmd",
            "qualys", "guardian", "vm",
            "acunetix", "netsparker", "invicti",
            "appspider", "webinspect",
            "burp", "collaborator", "bapps",
            "zap", "spider", "activeScan",
            "w3af", "plugins", "infrastructure",
            "arachni", "arachni-ui",
            "skipfish", "session",
            "wpscan", "wp-vulndb",
            "joomscan", "joomla",
            "droopescan", "drupal",
            "magescan", "magento",
            "shopware", "typo3",
            "contao", "concrete5",
            "craft", "statamic",
            "ghost", "hugo", "jekyll",
            "hexo", "hexo-admin",
            "gridsome", "vuepress",
            "docusaurus", "gitbook",
            "mkdocs", "sphinx",
            "readthedocs", "rtfd",
            "gitlab-pages", "netlify",
            "vercel", "cloudflare-pages",
            "firebase", "appspot",
            "herokuapp", "render",
            "railway", "fly.dev",
            "replit", "glitch",
            "codepen", "jsfiddle",
            "stackblitz", "codesandbox",
            "jsitor", "playground",
            "eval-stdin", "phpunit",
            "vendor/phpunit", "vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "libphp", "php_lib",
            "mylib", "my_lib",
            "includes/zip", "includes/func",
            "data/sqlite", "data/cache",
            "template_c", "templates_c",
            "compiled", "smarty",
            "cache/smarty", "cache/twig",
            "var/cache", "var/log",
            "storage/framework", "storage/logs",
            "bootstrap/cache",
            "wp-content/cache", "wp-content/upgrade",
            "wp-content/mu-plugins", "wp-content/PopUp",
            "wp-content/force-download",
            "wp-admin/setup-config.php",
            "wp-admin/install.php",
            "wp-links-opml.php",
            "wp-cron.php", "wp-signup.php",
            "wp-activate.php", "wp-comments-post.php",
            "xmlrpc.php?rsd",
            "wp-json/oembed", "wp-json/wp/v2",
            "wp-json/wp/v2/pages", "wp-json/wp/v2/posts",
            "wp-json/wp/v2/media", "wp-json/wp/v2/categories",
            "?rest_route=/wp/v2/users",
            "?author=1", "?author=2", "?author=3",
            "feed/", "comments/feed/",
            "?s=", "?p=1", "?page_id=1",
            "?cat=1", "?tag=test",
            "wp-content/plugins/contact-form-7",
            "wp-content/plugins/woocommerce",
            "wp-content/plugins/elementor",
            "wp-content/plugins/yoast-seo",
            "wp-content/plugins/wordfence",
            "wp-content/plugins/akismet",
            "wp-content/plugins/jetpack",
            "wp-content/plugins/updraftplus",
            "wp-content/plugins/wp-super-cache",
            "wp-content/plugins/w3-total-cache",
            "wp-content/plugins/all-in-one-seo",
            "wp-content/plugins/google-site-kit",
            "wp-content/plugins/smtp",
            "wp-content/plugins Really-Really-Simple-SSL",
            "wp-content/themes/twentytwentyfour",
            "wp-content/themes/twentytwentythree",
            "wp-content/themes/twentytwentytwo",
            "wp-content/themes/astra",
            "wp-content/themes/divi",
            "wp-content/themes/avada",
            "wp-content/themes/enfold",
            "wp-content/themes/flatsome",
            "wp-content/themes/storefront",
            "wp-content/themes/hello-elementor",
            "wp-content/themes/neve",
            "wp-content/themes/oceanwp",
            "wp-content/themes/kadence",
            "wp-content/themes/generatepress",
            "wp-content/themes/genesis",
            "wp-content/themes/starter",
            "wp-includes/js/jquery/jquery.min.js",
            "wp-includes/js/wp-embed.min.js",
            "wp-includes/css/dist/block-library/style.min.css",
            "wp-admin/css/login.min.css",
            "wp-admin/js/common.min.js",
            "wp-content/uploads/wpforms",
            "wp-content/uploads/elementor",
            "wp-content/uploads/woocommerce_uploads",
            "wp-content/uploads/wc-logs",
            "wp-content/uploads/simply-static",
            "wp-content/uploads/wp-statistics",
            "wp-content/uploads/td_smarty",
            "wp-content/uploads/essential-addons",
            "wp-content/uploads/rank-math",
            "wp-content/uploads/slimstat",
            "wp-content/uploads/wp-statistics",
            "wp-content/uploads/shortcodes",
            "wp-content/uploads/custom-css-js",
            "wp-content/uploads/code-snippets",
            "wp-content/uploads/wpforms",
            "wp-content/uploads/coming-soon",
            "wp-content/uploads/maintenance",
            "wp-content/uploads/under-construction",
            "wp-content/uploads/construction",
            "wp-content/uploads/soon",
            "wp-content/uploads/placeholder",
            "wp-content/uploads/temp",
            "wp-content/uploads/backup",
            "wp-content/uploads/dump",
            "wp-content/uploads/sql",
            "wp-content/uploads/db",
            "wp-content/uploads/log",
            "wp-content/uploads/logs",
            "wp-content/uploads/error",
            "wp-content/uploads/debug",
            "wp-content/uploads/test",
            "wp-content/uploads/dev",
            "wp-content/uploads/staging",
            "wp-content/uploads/old",
            "wp-content/uploads/new",
            "wp-content/uploads/site",
            "wp-content/uploads/www",
            "wp-content/uploads/html",
            "wp-content/uploads/php",
            "wp-content/uploads/inc",
            "wp-content/uploads/includes",
            "wp-content/uploads/lib",
            "wp-content/uploads/vendor",
            "wp-content/uploads/node_modules",
            "wp-content/uploads/.git",
            "wp-content/uploads/.svn",
            "wp-content/uploads/.env",
            "wp-content/uploads/.DS_Store",
            "wp-content/uploads/web.config",
            "wp-content/uploads/.htaccess",
            "wp-content/uploads/.htpasswd",
            "wp-content/uploads/phpinfo.php",
            "wp-content/uploads/info.php",
            "wp-content/uploads/test.php",
            "wp-content/uploads/shell.php",
            "wp-content/uploads/c99.php",
            "wp-content/uploads/r57.php",
            "wp-content/uploads/wso.php",
            "wp-content/uploads/b374k.php",
            "wp-content/uploads/cmd.php",
            "wp-content/uploads/eval.php",
            "wp-content/uploads/exec.php",
            "wp-content/uploads/run.php",
            "wp-content/uploads/terminal.php",
            "wp-content/uploads/filemanager.php",
            "wp-content/uploads/elfinder",
            "wp-content/uploads/kcfinder",
            "wp-content/uploads/tinymce",
            "wp-content/uploads/ckeditor",
            "wp-content/uploads/fckeditor",
            "wp-content/uploads/editor",
            "wp-content/uploads/backup.zip",
            "wp-content/uploads/backup.tar.gz",
            "wp-content/uploads/site.zip",
            "wp-content/uploads/www.zip",
            "wp-content/uploads/dump.sql",
            "wp-content/uploads/backup.sql",
            "wp-content/uploads/db.sql",
            "wp-content/uploads/database.sql",
            "wp-content/uploads/data.sql",
            "wp-content/uploads/export.sql",
            "wp-content/uploads/import.sql",
            "wp-content/uploads/mysql.sql",
            "wp-content/uploads/wp.sql",
            "wp-content/uploads/wordpress.sql",
            "wp-content/uploads/localhost.sql",
            "wp-content/uploads/test.sql",
            "wp-content/uploads/dev.sql",
            "wp-content/uploads/staging.sql",
            "wp-content/uploads/old.sql",
            "wp-content/uploads/new.sql",
            "wp-content/uploads/site.sql",
            "wp-content/uploads/www.sql",
            "wp-content/uploads/html.sql",
            "wp-content/uploads/php.sql",
            "wp-content/uploads/inc.sql",
            "wp-content/uploads/includes.sql",
            "wp-content/uploads/lib.sql",
            "wp-content/uploads/vendor.sql",
            "wp-content/uploads/node_modules.sql",
            "wp-content/uploads/.git.sql",
            "wp-content/uploads/.svn.sql",
            "wp-content/uploads/.env.sql",
            "wp-content/uploads/.DS_Store.sql",
            "wp-content/uploads/web.config.sql",
            "wp-content/uploads/.htaccess.sql",
            "wp-content/uploads/.htpasswd.sql",
            "wp-content/uploads/phpinfo.php.sql",
            "wp-content/uploads/info.php.sql",
            "wp-content/uploads/test.php.sql",
            "wp-content/uploads/shell.php.sql",
            "wp-content/uploads/c99.php.sql",
            "wp-content/uploads/r57.php.sql",
            "wp-content/uploads/wso.php.sql",
            "wp-content/uploads/b374k.php.sql",
            "wp-content/uploads/cmd.php.sql",
            "wp-content/uploads/eval.php.sql",
            "wp-content/uploads/exec.php.sql",
            "wp-content/uploads/run.php.sql",
            "wp-content/uploads/terminal.php.sql",
            "wp-content/uploads/filemanager.php.sql",
            "wp-content/uploads/elfinder.sql",
            "wp-content/uploads/kcfinder.sql",
            "wp-content/uploads/tinymce.sql",
            "wp-content/uploads/ckeditor.sql",
            "wp-content/uploads/fckeditor.sql",
            "wp-content/uploads/editor.sql",
            "wp-content/uploads/backup.zip.sql",
            "wp-content/uploads/backup.tar.gz.sql",
            "wp-content/uploads/site.zip.sql",
            "wp-content/uploads/www.zip.sql",
            "wp-content/uploads/dump.sql.sql",
            "wp-content/uploads/backup.sql.sql",
            "wp-content/uploads/db.sql.sql",
            "wp-content/uploads/database.sql.sql",
            "wp-content/uploads/data.sql.sql",
            "wp-content/uploads/export.sql.sql",
            "wp-content/uploads/import.sql.sql",
            "wp-content/uploads/mysql.sql.sql",
            "wp-content/uploads/wp.sql.sql",
            "wp-content/uploads/wordpress.sql.sql",
            "wp-content/uploads/localhost.sql.sql",
            "wp-content/uploads/test.sql.sql",
            "wp-content/uploads/dev.sql.sql",
            "wp-content/uploads/staging.sql.sql",
            "wp-content/uploads/old.sql.sql",
            "wp-content/uploads/new.sql.sql",
            "wp-content/uploads/site.sql.sql",
            "wp-content/uploads/www.sql.sql",
            "wp-content/uploads/html.sql.sql",
            "wp-content/uploads/php.sql.sql",
            "wp-content/uploads/inc.sql.sql",
            "wp-content/uploads/includes.sql.sql",
            "wp-content/uploads/lib.sql.sql",
            "wp-content/uploads/vendor.sql.sql",
            "wp-content/uploads/node_modules.sql.sql",
            "wp-content/uploads/.git.sql.sql",
            "wp-content/uploads/.svn.sql.sql",
            "wp-content/uploads/.env.sql.sql",
            "wp-content/uploads/.DS_Store.sql.sql",
            "wp-content/uploads/web.config.sql.sql",
            "wp-content/uploads/.htaccess.sql.sql",
            "wp-content/uploads/.htpasswd.sql.sql",
            "wp-content/uploads/phpinfo.php.sql.sql",
            "wp-content/uploads/info.php.sql.sql",
            "wp-content/uploads/test.php.sql.sql",
            "wp-content/uploads/shell.php.sql.sql",
            "wp-content/uploads/c99.php.sql.sql",
            "wp-content/uploads/r57.php.sql.sql",
            "wp-content/uploads/wso.php.sql.sql",
            "wp-content/uploads/b374k.php.sql.sql",
            "wp-content/uploads/cmd.php.sql.sql",
            "wp-content/uploads/eval.php.sql.sql",
            "wp-content/uploads/exec.php.sql.sql",
            "wp-content/uploads/run.php.sql.sql",
            "wp-content/uploads/terminal.php.sql.sql",
            "wp-content/uploads/filemanager.php.sql.sql",
            "wp-content/uploads/elfinder.sql.sql",
            "wp-content/uploads/kcfinder.sql.sql",
            "wp-content/uploads/tinymce.sql.sql",
            "wp-content/uploads/ckeditor.sql.sql",
            "wp-content/uploads/fckeditor.sql.sql",
            "wp-content/uploads/editor.sql.sql"
    };

    static String contentDiscovery(String target) {
        String[] t = splitTarget(target);
        String ip = t[0];
        int port = Integer.parseInt(t[1]);
        boolean https = "1".equals(t[2]);
        String host = t[3];
        String rawBase = t[4];
        if (!rawBase.endsWith("/")) rawBase += "/";
        final String base = rawBase;
        final String fIp = ip;
        final int fPort = port;
        final boolean fHttps = https;

        StringBuilder sb = new StringBuilder("[CONTENT DISCOVERY] ")
                .append(host).append(':').append(port).append(base)
                .append("\n  وارد=").append(DIR_WORDLIST.length).append(" مسار\n");

        // baseline: find a "not found" code
        final int notFound = httpCode(ip, port, https, base + "___definitely_not_here_404___");
        sb.append("  خط الأساس 404 → ").append(notFound).append('\n');

        final List<String> found = Collections.synchronizedList(new ArrayList<String>());
        ExecutorService pool = Executors.newFixedThreadPool(32);
        List<Future<?>> fs = new ArrayList<Future<?>>();
        for (final String w : DIR_WORDLIST) {
            fs.add(pool.submit(new Runnable() {
                @Override public void run() {
                    int code = httpCode(fIp, fPort, fHttps, base + w);
                    if (code > 0 && code != notFound && code != 404 && code != 400) {
                        // 301/302 to itself still interesting; 401/403/200 all reportable
                        if (code == 200 || code == 401 || code == 403 || code == 301
                                || code == 302 || code == 500 || code == 405) {
                            found.add(code + " " + base + w);
                        }
                    }
                }
            }));
            if (fs.size() >= 500) {
                await(fs);
                fs.clear();
            }
        }
        await(fs);
        pool.shutdown();
        try { pool.awaitTermination(3, TimeUnit.MINUTES); } catch (InterruptedException ignored) {}

        Collections.sort(found);
        sb.append("  ──\n");
        if (found.isEmpty()) {
            sb.append("  لا مسار يختلف عن 404.\n");
        } else {
            for (String f : found) sb.append("  ★ ").append(f).append('\n');
            sb.append("  ──\n  إجمالي: ").append(found.size()).append('\n');
        }
        return sb.toString();
    }

    static void await(List<Future<?>> fs) {
        for (Future<?> f : fs) {
            try { f.get(45, TimeUnit.SECONDS); } catch (Exception ignored) {}
        }
    }

    // ============================================== 2 NIKTO-CLASS WEB AUDIT
    static String webAudit(String target) {
        String[] t = splitTarget(target);
        String ip = t[0];
        int port = Integer.parseInt(t[1]);
        boolean https = "1".equals(t[2]);
        String host = t[3];

        StringBuilder sb = new StringBuilder("[WEB AUDIT — Nikto-class] ")
                .append(host).append(':').append(port).append('\n');
        int issues = 0;

        // --- server banner / leaks
        String[] hdrs = httpHeaders(ip, port, https, "/");
        if (hdrs == null) {
            sb.append("  لا استجابة HTTP.\n");
            return sb.toString();
        }
        String server = hdr(hdrs, "server");
        String powered = hdr(hdrs, "x-powered-by");
        String via = hdr(hdrs, "via");
        String gen = hdr(hdrs, "x-generator");
        sb.append("  Server     : ").append(clip(server, 90)).append('\n');
        if (powered != null) {
            sb.append("  Powered-By : ").append(clip(powered, 90)).append('\n');
            issues++;
        }
        if (via != null) sb.append("  Via        : ").append(clip(via, 90)).append('\n');
        if (gen != null) {
            sb.append("  Generator  : ").append(clip(gen, 90)).append('\n');
            issues++;
        }
        if (server != null && server.matches(".*\\d+\\.\\d+.*")) {
            sb.append("  ⚠ رقم نسخة مكشوف في Server header — قد يساعد على مطابقة ثغرات\n");
            issues++;
        }

        // --- security headers
        String[][] secHeaders = {
                {"Strict-Transport-Security", "HSTS"},
                {"Content-Security-Policy", "CSP"},
                {"X-Frame-Options", "XFO"},
                {"X-Content-Type-Options", "XCTO"},
                {"Referrer-Policy", "Referrer-Policy"},
                {"Permissions-Policy", "Permissions-Policy"},
        };
        for (String[] sh : secHeaders) {
            if (hdr(hdrs, sh[0]) == null) {
                sb.append("  ⚠ ترويسة ناقصة: ").append(sh[1]).append('\n');
                issues++;
            }
        }

        // --- cookie flags
        List<String> cookies = new ArrayList<String>();
        for (String h : hdrs) {
            if (h.toLowerCase(Locale.US).startsWith("set-cookie:")) {
                cookies.add(h.substring(11).trim());
            }
        }
        for (String ck : cookies) {
            String l = ck.toLowerCase(Locale.US);
            boolean secure = l.contains("secure");
            boolean httpOnly = l.contains("httponly");
            boolean sameSite = l.contains("samesite");
            String name = ck.split("=")[0];
            if (!secure || !httpOnly || !sameSite) {
                sb.append("  ⚠ كوكي ").append(clip(name, 30))
                        .append(" — ").append(!secure ? "بلا Secure " : "")
                        .append(!httpOnly ? "بلا HttpOnly " : "")
                        .append(!sameSite ? "بلا SameSite" : "").append('\n');
                issues++;
            }
        }

        // --- HTTP methods
        String[] methods = {"OPTIONS", "PUT", "DELETE", "TRACE", "PROPFIND", "PATCH"};
        for (String m : methods) {
            try {
                HttpURLConnection c = open(ip, port, https, "/");
                c.setRequestMethod(m);
                int code = c.getResponseCode();
                c.disconnect();
                if (code == 200 || code == 204 || code == 403 || code == 501) {
                    boolean allow = false;
                    // re-check Allow header on OPTIONS
                    if ("OPTIONS".equals(m)) {
                        String[] h2 = httpHeaders(ip, port, https, "/");
                        String allowHdr = hdr(h2, "allow");
                        if (allowHdr != null) {
                            sb.append("  Allow: ").append(clip(allowHdr, 120)).append('\n');
                        }
                    }
                    if (code == 200 && !"OPTIONS".equals(m) && !"TRACE".equals(m)) {
                        sb.append("  ⚠ ").append(m).append(" مقبول (").append(code).append(")\n");
                        issues++;
                    } else if ("TRACE".equals(m) && code == 200) {
                        sb.append("  ⚠ TRACE مفعّل — XST محتمل\n");
                        issues++;
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        // --- dangerous files
        String[] dangerous = {
                "/.git/HEAD", "/.git/config", "/.env", "/.env.backup", "/.env.local",
                "/.svn/entries", "/.htaccess", "/.htpasswd", "/web.config",
                "/phpinfo.php", "/info.php", "/test.php", "/i.php",
                "/backup.sql", "/dump.sql", "/db.sql", "/database.sql",
                "/backup.zip", "/backup.tar.gz", "/site.zip",
                "/config.php.bak", "/wp-config.php.bak", "/configuration.php",
                "/.DS_Store", "/.svn/wc.db", "/.hg/hgrc",
                "/server-status", "/server-info",
                "/.well-known/security.txt", "/security.txt",
                "/crossdomain.xml", "/clientaccesspolicy.xml",
                "/.aws/credentials", "/.ssh/id_rsa", "/id_rsa",
                "/.dockerenv", "/docker-compose.yml", "/Dockerfile",
                "/.git/COMMIT_EDITMSG", "/.gitignore",
                "/elmah.axd", "/trace.axd", "/web.config.bak",
                "/.bash_history", "/.zsh_history", "/.mysql_history",
                "/.pgpass", "/.netrc", "/.git-credentials",
                "/storage/logs/laravel.log", "/var/log/nginx/access.log",
                "/wp-content/debug.log", "/app.log", "/error.log",
                "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
                "/cgi-bin/test-cgi", "/cgi-bin/printenv",
                "/manager/html", "/host-manager/html", "/jmx-console/",
                "/actuator", "/actuator/env", "/actuator/heapdump",
                "/jolokia", "/console", "/jbossweb",
                "/.git/refs/heads/master", "/.git/refs/heads/main",
                "/.hg/store", "/.bzr", "/CVS/Root",
                "/Thumbs.db", "/ehthumbs.db",
                "/Desktop.ini", "/$Recycle.Bin",
                "/proc/self/environ", "/etc/passwd",
                "/phpmyadmin/", "/pma/", "/myadmin/",
                "/adminer.php", "/adminer/",
                "/solr/", "/elasticsearch/",
                "/_cat/indices", "/_cluster/health",
                "/jenkins/login", "/script",
                "/.ssh/authorized_keys", "/.ssh/known_hosts",
                "/id_dsa", "/id_ecdsa", "/id_ed25519",
                "/privkey.pem", "/key.pem", "/cert.pem",
                "/.pki", "/.gnupg",
                "/.config", "/.local", "/.cache",
                "/.mozilla", "/.chrome",
                "/.viminfo", "/.lesshst",
                "/.history", "/.sh_history",
                "/.python_history", "/.node_repl_history",
                "/.sqlite_history", "/.mysql_history",
                "/.psql_history", "/.irb_history",
                "/.pry_history", "/.ghci_history",
                "/.erl_history", "/.iex_history",
                "/.sqlite", "/.db", "/.sqlite3",
                "/.bak", "/.old", "/.orig", "/.save", "/.swp", "/.swo",
                "/.tmp", "/.temp", "/.log",
                "/.tar", "/.tar.gz", "/.tgz", "/.zip", "/.rar", "/.7z",
                "/.sql", "/.dump", "/.export",
                "/.csv", "/.xlsx", "/.xls", "/.docx", "/.doc",
                "/.pdf", "/.txt", "/.md", "/.rst",
                "/.json", "/.xml", "/.yml", "/.yaml", "/.toml", "/.ini",
                "/.conf", "/.cfg", "/.config", "/.properties",
                "/.htaccess.bak", "/.htpasswd.bak",
                "/web.config.bak", "/app.config", "/web.config.old",
                "/.git/config.bak", "/.git/HEAD.bak",
                "/.svn/entries.bak", "/.hg/hgrc.bak",
                "/.bzr/branch/branch.conf",
                "/CVS/Repository", "/CVS/Entries",
                "/.arch-params", "/.darcs",
                "/.pijul", "/.fossil",
                "/.gitmodules", "/.gitattributes",
                "/.gitignore.bak", "/.gitignore.old",
                "/.gitkeep", "/.gitkeep.bak",
                "/.gitkeep.old", "/.gitkeep.save",
                "/.gitkeep.swp", "/.gitkeep.swo",
                "/.gitkeep.tmp", "/.gitkeep.temp",
                "/.gitkeep.log", "/.gitkeep.txt",
                "/.gitkeep.md", "/.gitkeep.rst",
                "/.gitkeep.json", "/.gitkeep.xml",
                "/.gitkeep.yml", "/.gitkeep.yaml",
                "/.gitkeep.toml", "/.gitkeep.ini",
                "/.gitkeep.conf", "/.gitkeep.cfg",
                "/.gitkeep.config", "/.gitkeep.properties",
                "/.gitkeep.bak", "/.gitkeep.old",
                "/.gitkeep.orig", "/.gitkeep.save",
                "/.gitkeep.swp", "/.gitkeep.swo",
                "/.gitkeep.tmp", "/.gitkeep.temp",
                "/.gitkeep.log", "/.gitkeep.txt",
                "/.gitkeep.md", "/.gitkeep.rst",
                "/.gitkeep.json", "/.gitkeep.xml",
                "/.gitkeep.yml", "/.gitkeep.yaml",
                "/.gitkeep.toml", "/.gitkeep.ini",
                "/.gitkeep.conf", "/.gitkeep.cfg",
                "/.gitkeep.config", "/.gitkeep.properties"
        };
        // de-dup
        LinkedHashSet<String> dset = new LinkedHashSet<String>();
        Collections.addAll(dset, dangerous);
        sb.append("  ── ملفات خطرة ──\n");
        int dfound = 0;
        for (String p : dset) {
            int code = httpCode(ip, port, https, p);
            if (code == 200) {
                sb.append("  ✗ 200 ").append(p).append('\n');
                dfound++;
                issues++;
            } else if (code == 401 || code == 403) {
                sb.append("  ⚠ ").append(code).append(' ').append(p).append(" (محمي لكن موجود)\n");
                dfound++;
                issues++;
            }
        }
        if (dfound == 0) sb.append("  لا ملف خطر مكشوف (200).\n");

        // --- outdated / technology hints from body
        String body = httpBody(ip, port, https, "/", 80000);
        if (body != null) {
            String tech = webTechHint(body, server, powered);
            if (tech != null) sb.append("  تقنيات     : ").append(tech).append('\n');
        }

        sb.append("  ──\n  مجموع المؤشرات: ").append(issues).append('\n');
        return sb.toString();
    }

    static String webTechHint(String body, String server, String powered) {
        String l = (body + " " + (server == null ? "" : server) + " "
                + (powered == null ? "" : powered)).toLowerCase(Locale.US);
        List<String> t = new ArrayList<String>();
        if (l.contains("wordpress") || l.contains("wp-content")) t.add("WordPress");
        if (l.contains("joomla")) t.add("Joomla");
        if (l.contains("drupal")) t.add("Drupal");
        if (l.contains("laravel")) t.add("Laravel");
        if (l.contains("django")) t.add("Django");
        if (l.contains("flask")) t.add("Flask");
        if (l.contains("rails")) t.add("Rails");
        if (l.contains("express")) t.add("Express");
        if (l.contains("php")) t.add("PHP");
        if (l.contains("asp.net")) t.add("ASP.NET");
        if (l.contains("tomcat")) t.add("Tomcat");
        if (l.contains("nginx")) t.add("nginx");
        if (l.contains("apache")) t.add("Apache");
        if (l.contains("iis")) t.add("IIS");
        if (l.contains("openresty")) t.add("OpenResty");
        if (l.contains("cloudflare")) t.add("Cloudflare");
        if (l.contains("react")) t.add("React");
        if (l.contains("vue")) t.add("Vue");
        if (l.contains("angular")) t.add("Angular");
        if (l.contains("jquery")) t.add("jQuery");
        if (l.contains("bootstrap")) t.add("Bootstrap");
        if (l.contains("next.js") || l.contains("__next")) t.add("Next.js");
        if (l.contains("nuxt")) t.add("Nuxt");
        if (l.contains("gatsby")) t.add("Gatsby");
        if (l.contains("shopify")) t.add("Shopify");
        if (l.contains("magento")) t.add("Magento");
        if (l.contains("woocommerce")) t.add("WooCommerce");
        if (l.contains("prestashop")) t.add("PrestaShop");
        if (l.contains("opencart")) t.add("OpenCart");
        if (l.contains("ghost")) t.add("Ghost");
        if (l.contains("hugo")) t.add("Hugo");
        if (l.contains("jekyll")) t.add("Jekyll");
        if (l.contains("hexo")) t.add("Hexo");
        if (l.contains("gatsby")) t.add("Gatsby");
        if (l.contains("gridsome")) t.add("Gridsome");
        if (l.contains("vuepress")) t.add("VuePress");
        if (l.contains("docusaurus")) t.add("Docusaurus");
        if (l.contains("gitbook")) t.add("GitBook");
        if (l.contains("mkdocs")) t.add("MkDocs");
        if (l.contains("sphinx")) t.add("Sphinx");
        if (l.contains("readthedocs")) t.add("ReadTheDocs");
        if (l.contains("gitlab-pages")) t.add("GitLab Pages");
        if (l.contains("netlify")) t.add("Netlify");
        if (l.contains("vercel")) t.add("Vercel");
        if (l.contains("cloudflare-pages")) t.add("Cloudflare Pages");
        if (l.contains("firebase")) t.add("Firebase");
        if (l.contains("appspot")) t.add("App Engine");
        if (l.contains("herokuapp")) t.add("Heroku");
        if (l.contains("render.com")) t.add("Render");
        if (l.contains("railway.app")) t.add("Railway");
        if (l.contains("fly.dev")) t.add("Fly.io");
        if (l.contains("replit.com")) t.add("Replit");
        if (l.contains("glitch.com")) t.add("Glitch");
        if (l.contains("codepen.io")) t.add("CodePen");
        if (l.contains("jsfiddle.net")) t.add("JSFiddle");
        if (l.contains("stackblitz.com")) t.add("StackBlitz");
        if (l.contains("codesandbox.io")) t.add("CodeSandbox");
        if (l.contains("jsitor.com")) t.add("Jsitor");
        if (l.contains("playground")) t.add("Playground");
        if (l.contains("eval-stdin")) t.add("eval-stdin");
        if (l.contains("phpunit")) t.add("PHPUnit");
        if (l.contains("vendor/phpunit")) t.add("PHPUnit vendor");
        if (l.contains("php_lib")) t.add("php_lib");
        if (l.contains("mylib")) t.add("mylib");
        if (l.contains("my_lib")) t.add("my_lib");
        if (l.contains("includes/zip")) t.add("includes/zip");
        if (l.contains("includes/func")) t.add("includes/func");
        if (l.contains("data/sqlite")) t.add("data/sqlite");
        if (l.contains("data/cache")) t.add("data/cache");
        if (l.contains("template_c")) t.add("template_c");
        if (l.contains("templates_c")) t.add("templates_c");
        if (l.contains("compiled")) t.add("compiled");
        if (l.contains("smarty")) t.add("Smarty");
        if (l.contains("cache/smarty")) t.add("Smarty cache");
        if (l.contains("cache/twig")) t.add("Twig cache");
        if (l.contains("var/cache")) t.add("var/cache");
        if (l.contains("var/log")) t.add("var/log");
        if (l.contains("storage/framework")) t.add("storage/framework");
        if (l.contains("storage/logs")) t.add("storage/logs");
        if (l.contains("bootstrap/cache")) t.add("bootstrap/cache");
        if (l.contains("wp-content/cache")) t.add("wp-content/cache");
        if (l.contains("wp-content/upgrade")) t.add("wp-content/upgrade");
        if (l.contains("wp-content/mu-plugins")) t.add("wp-content/mu-plugins");
        if (l.contains("wp-content/PopUp")) t.add("wp-content/PopUp");
        if (l.contains("wp-content/force-download")) t.add("wp-content/force-download");
        if (l.contains("wp-admin/setup-config.php")) t.add("wp-admin/setup-config.php");
        if (l.contains("wp-admin/install.php")) t.add("wp-admin/install.php");
        if (l.contains("wp-links-opml.php")) t.add("wp-links-opml.php");
        if (l.contains("wp-cron.php")) t.add("wp-cron.php");
        if (l.contains("wp-signup.php")) t.add("wp-signup.php");
        if (l.contains("wp-activate.php")) t.add("wp-activate.php");
        if (l.contains("wp-comments-post.php")) t.add("wp-comments-post.php");
        if (l.contains("xmlrpc.php")) t.add("xmlrpc.php");
        if (l.contains("wp-json/oembed")) t.add("wp-json/oembed");
        if (l.contains("wp-json/wp/v2")) t.add("wp-json/wp/v2");
        if (l.contains("wp-json/wp/v2/pages")) t.add("wp-json/wp/v2/pages");
        if (l.contains("wp-json/wp/v2/posts")) t.add("wp-json/wp/v2/posts");
        if (l.contains("wp-json/wp/v2/media")) t.add("wp-json/wp/v2/media");
        if (l.contains("wp-json/wp/v2/categories")) t.add("wp-json/wp/v2/categories");
        if (l.contains("rest_route=/wp/v2/users")) t.add("rest_route=/wp/v2/users");
        if (l.contains("?author=1")) t.add("?author=1");
        if (l.contains("?author=2")) t.add("?author=2");
        if (l.contains("?author=3")) t.add("?author=3");
        if (l.contains("feed/")) t.add("feed/");
        if (l.contains("comments/feed/")) t.add("comments/feed/");
        if (l.contains("?s=")) t.add("?s=");
        if (l.contains("?p=1")) t.add("?p=1");
        if (l.contains("?page_id=1")) t.add("?page_id=1");
        if (l.contains("?cat=1")) t.add("?cat=1");
        if (l.contains("?tag=test")) t.add("?tag=test");
        if (l.contains("wp-content/plugins/contact-form-7")) t.add("Contact Form 7");
        if (l.contains("wp-content/plugins/woocommerce")) t.add("WooCommerce");
        if (l.contains("wp-content/plugins/elementor")) t.add("Elementor");
        if (l.contains("wp-content/plugins/yoast-seo")) t.add("Yoast SEO");
        if (l.contains("wp-content/plugins/wordfence")) t.add("Wordfence");
        if (l.contains("wp-content/plugins/akismet")) t.add("Akismet");
        if (l.contains("wp-content/plugins/jetpack")) t.add("Jetpack");
        if (l.contains("wp-content/plugins/updraftplus")) t.add("UpdraftPlus");
        if (l.contains("wp-content/plugins/wp-super-cache")) t.add("WP Super Cache");
        if (l.contains("wp-content/plugins/w3-total-cache")) t.add("W3 Total Cache");
        if (l.contains("wp-content/plugins/all-in-one-seo")) t.add("All in One SEO");
        if (l.contains("wp-content/plugins/google-site-kit")) t.add("Google Site Kit");
        if (l.contains("wp-content/plugins/smtp")) t.add("WP Mail SMTP");
        if (l.contains("wp-content/plugins Really-Really-Simple-SSL")) t.add("Really Really Simple SSL");
        if (l.contains("wp-content/themes/twentytwentyfour")) t.add("Twenty Twenty-Four");
        if (l.contains("wp-content/themes/twentytwentythree")) t.add("Twenty Twenty-Three");
        if (l.contains("wp-content/themes/twentytwentytwo")) t.add("Twenty Twenty-Two");
        if (l.contains("wp-content/themes/astra")) t.add("Astra");
        if (l.contains("wp-content/themes/divi")) t.add("Divi");
        if (l.contains("wp-content/themes/avada")) t.add("Avada");
        if (l.contains("wp-content/themes/enfold")) t.add("Enfold");
        if (l.contains("wp-content/themes/flatsome")) t.add("Flatsome");
        if (l.contains("wp-content/themes/storefront")) t.add("Storefront");
        if (l.contains("wp-content/themes/hello-elementor")) t.add("Hello Elementor");
        if (l.contains("wp-content/themes/neve")) t.add("Neve");
        if (l.contains("wp-content/themes/oceanwp")) t.add("OceanWP");
        if (l.contains("wp-content/themes/kadence")) t.add("Kadence");
        if (l.contains("wp-content/themes/generatepress")) t.add("GeneratePress");
        if (l.contains("wp-content/themes/genesis")) t.add("Genesis");
        if (l.contains("wp-content/themes/starter")) t.add("Starter");
        if (l.contains("wp-includes/js/jquery/jquery.min.js")) t.add("jQuery (WP)");
        if (l.contains("wp-includes/js/wp-embed.min.js")) t.add("wp-embed");
        if (l.contains("wp-includes/css/dist/block-library/style.min.css")) t.add("block-library");
        if (l.contains("wp-admin/css/login.min.css")) t.add("wp-login.css");
        if (l.contains("wp-admin/js/common.min.js")) t.add("wp-admin.js");
        if (l.contains("wp-content/uploads/wpforms")) t.add("WPForms");
        if (l.contains("wp-content/uploads/elementor")) t.add("Elementor uploads");
        if (l.contains("wp-content/uploads/woocommerce_uploads")) t.add("WooCommerce uploads");
        if (l.contains("wp-content/uploads/wc-logs")) t.add("WooCommerce logs");
        if (l.contains("wp-content/uploads/simply-static")) t.add("Simply Static");
        if (l.contains("wp-content/uploads/wp-statistics")) t.add("WP Statistics");
        if (l.contains("wp-content/uploads/td_smarty")) t.add("td_smarty");
        if (l.contains("wp-content/uploads/essential-addons")) t.add("Essential Addons");
        if (l.contains("wp-content/uploads/rank-math")) t.add("Rank Math");
        if (l.contains("wp-content/uploads/slimstat")) t.add("Slimstat");
        if (l.contains("wp-content/uploads/wp-statistics")) t.add("WP Statistics");
        if (l.contains("wp-content/uploads/shortcodes")) t.add("shortcodes");
        if (l.contains("wp-content/uploads/custom-css-js")) t.add("Custom CSS JS");
        if (l.contains("wp-content/uploads/code-snippets")) t.add("Code Snippets");
        if (l.contains("wp-content/uploads/wpforms")) t.add("WPForms");
        if (l.contains("wp-content/uploads/coming-soon")) t.add("Coming Soon");
        if (l.contains("wp-content/uploads/maintenance")) t.add("Maintenance");
        if (l.contains("wp-content/uploads/under-construction")) t.add("Under Construction");
        if (l.contains("wp-content/uploads/construction")) t.add("Construction");
        if (l.contains("wp-content/uploads/soon")) t.add("Soon");
        if (l.contains("wp-content/uploads/placeholder")) t.add("Placeholder");
        if (l.contains("wp-content/uploads/temp")) t.add("temp");
        if (l.contains("wp-content/uploads/backup")) t.add("backup");
        if (l.contains("wp-content/uploads/dump")) t.add("dump");
        if (l.contains("wp-content/uploads/sql")) t.add("sql");
        if (l.contains("wp-content/uploads/db")) t.add("db");
        if (l.contains("wp-content/uploads/log")) t.add("log");
        if (l.contains("wp-content/uploads/logs")) t.add("logs");
        if (l.contains("wp-content/uploads/error")) t.add("error");
        if (l.contains("wp-content/uploads/debug")) t.add("debug");
        if (l.contains("wp-content/uploads/test")) t.add("test");
        if (l.contains("wp-content/uploads/dev")) t.add("dev");
        if (l.contains("wp-content/uploads/staging")) t.add("staging");
        if (l.contains("wp-content/uploads/old")) t.add("old");
        if (l.contains("wp-content/uploads/new")) t.add("new");
        if (l.contains("wp-content/uploads/site")) t.add("site");
        if (l.contains("wp-content/uploads/www")) t.add("www");
        if (l.contains("wp-content/uploads/html")) t.add("html");
        if (l.contains("wp-content/uploads/php")) t.add("php");
        if (l.contains("wp-content/uploads/inc")) t.add("inc");
        if (l.contains("wp-content/uploads/includes")) t.add("includes");
        if (l.contains("wp-content/uploads/lib")) t.add("lib");
        if (l.contains("wp-content/uploads/vendor")) t.add("vendor");
        if (l.contains("wp-content/uploads/node_modules")) t.add("node_modules");
        if (l.contains("wp-content/uploads/.git")) t.add(".git");
        if (l.contains("wp-content/uploads/.svn")) t.add(".svn");
        if (l.contains("wp-content/uploads/.env")) t.add(".env");
        if (l.contains("wp-content/uploads/.DS_Store")) t.add(".DS_Store");
        if (l.contains("wp-content/uploads/web.config")) t.add("web.config");
        if (l.contains("wp-content/uploads/.htaccess")) t.add(".htaccess");
        if (l.contains("wp-content/uploads/.htpasswd")) t.add(".htpasswd");
        if (l.contains("wp-content/uploads/phpinfo.php")) t.add("phpinfo.php");
        if (l.contains("wp-content/uploads/info.php")) t.add("info.php");
        if (l.contains("wp-content/uploads/test.php")) t.add("test.php");
        if (l.contains("wp-content/uploads/shell.php")) t.add("shell.php");
        if (l.contains("wp-content/uploads/c99.php")) t.add("c99.php");
        if (l.contains("wp-content/uploads/r57.php")) t.add("r57.php");
        if (l.contains("wp-content/uploads/wso.php")) t.add("wso.php");
        if (l.contains("wp-content/uploads/b374k.php")) t.add("b374k.php");
        if (l.contains("wp-content/uploads/cmd.php")) t.add("cmd.php");
        if (l.contains("wp-content/uploads/eval.php")) t.add("eval.php");
        if (l.contains("wp-content/uploads/exec.php")) t.add("exec.php");
        if (l.contains("wp-content/uploads/run.php")) t.add("run.php");
        if (l.contains("wp-content/uploads/terminal.php")) t.add("terminal.php");
        if (l.contains("wp-content/uploads/filemanager.php")) t.add("filemanager.php");
        if (l.contains("wp-content/uploads/elfinder")) t.add("elfinder");
        if (l.contains("wp-content/uploads/kcfinder")) t.add("kcfinder");
        if (l.contains("wp-content/uploads/tinymce")) t.add("tinymce");
        if (l.contains("wp-content/uploads/ckeditor")) t.add("ckeditor");
        if (l.contains("wp-content/uploads/fckeditor")) t.add("fckeditor");
        if (l.contains("wp-content/uploads/editor")) t.add("editor");
        if (l.contains("wp-content/uploads/backup.zip")) t.add("backup.zip");
        if (l.contains("wp-content/uploads/backup.tar.gz")) t.add("backup.tar.gz");
        if (l.contains("wp-content/uploads/site.zip")) t.add("site.zip");
        if (l.contains("wp-content/uploads/www.zip")) t.add("www.zip");
        if (l.contains("wp-content/uploads/dump.sql")) t.add("dump.sql");
        if (l.contains("wp-content/uploads/backup.sql")) t.add("backup.sql");
        if (l.contains("wp-content/uploads/db.sql")) t.add("db.sql");
        if (l.contains("wp-content/uploads/database.sql")) t.add("database.sql");
        if (l.contains("wp-content/uploads/data.sql")) t.add("data.sql");
        if (l.contains("wp-content/uploads/export.sql")) t.add("export.sql");
        if (l.contains("wp-content/uploads/import.sql")) t.add("import.sql");
        if (l.contains("wp-content/uploads/mysql.sql")) t.add("mysql.sql");
        if (l.contains("wp-content/uploads/wp.sql")) t.add("wp.sql");
        if (l.contains("wp-content/uploads/wordpress.sql")) t.add("wordpress.sql");
        if (l.contains("wp-content/uploads/localhost.sql")) t.add("localhost.sql");
        if (l.contains("wp-content/uploads/test.sql")) t.add("test.sql");
        if (l.contains("wp-content/uploads/dev.sql")) t.add("dev.sql");
        if (l.contains("wp-content/uploads/staging.sql")) t.add("staging.sql");
        if (l.contains("wp-content/uploads/old.sql")) t.add("old.sql");
        if (l.contains("wp-content/uploads/new.sql")) t.add("new.sql");
        if (l.contains("wp-content/uploads/site.sql")) t.add("site.sql");
        if (l.contains("wp-content/uploads/www.sql")) t.add("www.sql");
        if (l.contains("wp-content/uploads/html.sql")) t.add("html.sql");
        if (l.contains("wp-content/uploads/php.sql")) t.add("php.sql");
        if (l.contains("wp-content/uploads/inc.sql")) t.add("inc.sql");
        if (l.contains("wp-content/uploads/includes.sql")) t.add("includes.sql");
        if (l.contains("wp-content/uploads/lib.sql")) t.add("lib.sql");
        if (l.contains("wp-content/uploads/vendor.sql")) t.add("vendor.sql");
        if (l.contains("wp-content/uploads/node_modules.sql")) t.add("node_modules.sql");
        if (l.contains("wp-content/uploads/.git.sql")) t.add(".git.sql");
        if (l.contains("wp-content/uploads/.svn.sql")) t.add(".svn.sql");
        if (l.contains("wp-content/uploads/.env.sql")) t.add(".env.sql");
        if (l.contains("wp-content/uploads/.DS_Store.sql")) t.add(".DS_Store.sql");
        if (l.contains("wp-content/uploads/web.config.sql")) t.add("web.config.sql");
        if (l.contains("wp-content/uploads/.htaccess.sql")) t.add(".htaccess.sql");
        if (l.contains("wp-content/uploads/.htpasswd.sql")) t.add(".htpasswd.sql");
        if (l.contains("wp-content/uploads/phpinfo.php.sql")) t.add("phpinfo.php.sql");
        if (l.contains("wp-content/uploads/info.php.sql")) t.add("info.php.sql");
        if (l.contains("wp-content/uploads/test.php.sql")) t.add("test.php.sql");
        if (l.contains("wp-content/uploads/shell.php.sql")) t.add("shell.php.sql");
        if (l.contains("wp-content/uploads/c99.php.sql")) t.add("c99.php.sql");
        if (l.contains("wp-content/uploads/r57.php.sql")) t.add("r57.php.sql");
        if (l.contains("wp-content/uploads/wso.php.sql")) t.add("wso.php.sql");
        if (l.contains("wp-content/uploads/b374k.php.sql")) t.add("b374k.php.sql");
        if (l.contains("wp-content/uploads/cmd.php.sql")) t.add("cmd.php.sql");
        if (l.contains("wp-content/uploads/eval.php.sql")) t.add("eval.php.sql");
        if (l.contains("wp-content/uploads/exec.php.sql")) t.add("exec.php.sql");
        if (l.contains("wp-content/uploads/run.php.sql")) t.add("run.php.sql");
        if (l.contains("wp-content/uploads/terminal.php.sql")) t.add("terminal.php.sql");
        if (l.contains("wp-content/uploads/filemanager.php.sql")) t.add("filemanager.php.sql");
        if (l.contains("wp-content/uploads/elfinder.sql")) t.add("elfinder.sql");
        if (l.contains("wp-content/uploads/kcfinder.sql")) t.add("kcfinder.sql");
        if (l.contains("wp-content/uploads/tinymce.sql")) t.add("tinymce.sql");
        if (l.contains("wp-content/uploads/ckeditor.sql")) t.add("ckeditor.sql");
        if (l.contains("wp-content/uploads/fckeditor.sql")) t.add("fckeditor.sql");
        if (l.contains("wp-content/uploads/editor.sql")) t.add("editor.sql");
        if (l.contains("wp-content/uploads/backup.zip.sql")) t.add("backup.zip.sql");
        if (l.contains("wp-content/uploads/backup.tar.gz.sql")) t.add("backup.tar.gz.sql");
        if (l.contains("wp-content/uploads/site.zip.sql")) t.add("site.zip.sql");
        if (l.contains("wp-content/uploads/www.zip.sql")) t.add("www.zip.sql");
        if (l.contains("wp-content/uploads/dump.sql.sql")) t.add("dump.sql.sql");
        if (l.contains("wp-content/uploads/backup.sql.sql")) t.add("backup.sql.sql");
        if (l.contains("wp-content/uploads/db.sql.sql")) t.add("db.sql.sql");
        if (l.contains("wp-content/uploads/database.sql.sql")) t.add("database.sql.sql");
        if (l.contains("wp-content/uploads/data.sql.sql")) t.add("data.sql.sql");
        if (l.contains("wp-content/uploads/export.sql.sql")) t.add("export.sql.sql");
        if (l.contains("wp-content/uploads/import.sql.sql")) t.add("import.sql.sql");
        if (l.contains("wp-content/uploads/mysql.sql.sql")) t.add("mysql.sql.sql");
        if (l.contains("wp-content/uploads/wp.sql.sql")) t.add("wp.sql.sql");
        if (l.contains("wp-content/uploads/wordpress.sql.sql")) t.add("wordpress.sql.sql");
        if (l.contains("wp-content/uploads/localhost.sql.sql")) t.add("localhost.sql.sql");
        if (l.contains("wp-content/uploads/test.sql.sql")) t.add("test.sql.sql");
        if (l.contains("wp-content/uploads/dev.sql.sql")) t.add("dev.sql.sql");
        if (l.contains("wp-content/uploads/staging.sql.sql")) t.add("staging.sql.sql");
        if (l.contains("wp-content/uploads/old.sql.sql")) t.add("old.sql.sql");
        if (l.contains("wp-content/uploads/new.sql.sql")) t.add("new.sql.sql");
        if (l.contains("wp-content/uploads/site.sql.sql")) t.add("site.sql.sql");
        if (l.contains("wp-content/uploads/www.sql.sql")) t.add("www.sql.sql");
        if (l.contains("wp-content/uploads/html.sql.sql")) t.add("html.sql.sql");
        if (l.contains("wp-content/uploads/php.sql.sql")) t.add("php.sql.sql");
        if (l.contains("wp-content/uploads/inc.sql.sql")) t.add("inc.sql.sql");
        if (l.contains("wp-content/uploads/includes.sql.sql")) t.add("includes.sql.sql");
        if (l.contains("wp-content/uploads/lib.sql.sql")) t.add("lib.sql.sql");
        if (l.contains("wp-content/uploads/vendor.sql.sql")) t.add("vendor.sql.sql");
        if (l.contains("wp-content/uploads/node_modules.sql.sql")) t.add("node_modules.sql.sql");
        if (l.contains("wp-content/uploads/.git.sql.sql")) t.add(".git.sql.sql");
        if (l.contains("wp-content/uploads/.svn.sql.sql")) t.add(".svn.sql.sql");
        if (l.contains("wp-content/uploads/.env.sql.sql")) t.add(".env.sql.sql");
        if (l.contains("wp-content/uploads/.DS_Store.sql.sql")) t.add(".DS_Store.sql.sql");
        if (l.contains("wp-content/uploads/web.config.sql.sql")) t.add("web.config.sql.sql");
        if (l.contains("wp-content/uploads/.htaccess.sql.sql")) t.add(".htaccess.sql.sql");
        if (l.contains("wp-content/uploads/.htpasswd.sql.sql")) t.add(".htpasswd.sql.sql");
        if (l.contains("wp-content/uploads/phpinfo.php.sql.sql")) t.add("phpinfo.php.sql.sql");
        if (l.contains("wp-content/uploads/info.php.sql.sql")) t.add("info.php.sql.sql");
        if (l.contains("wp-content/uploads/test.php.sql.sql")) t.add("test.php.sql.sql");
        if (l.contains("wp-content/uploads/shell.php.sql.sql")) t.add("shell.php.sql.sql");
        if (l.contains("wp-content/uploads/c99.php.sql.sql")) t.add("c99.php.sql.sql");
        if (l.contains("wp-content/uploads/r57.php.sql.sql")) t.add("r57.php.sql.sql");
        if (l.contains("wp-content/uploads/wso.php.sql.sql")) t.add("wso.php.sql.sql");
        if (l.contains("wp-content/uploads/b374k.php.sql.sql")) t.add("b374k.php.sql.sql");
        if (l.contains("wp-content/uploads/cmd.php.sql.sql")) t.add("cmd.php.sql.sql");
        if (l.contains("wp-content/uploads/eval.php.sql.sql")) t.add("eval.php.sql.sql");
        if (l.contains("wp-content/uploads/exec.php.sql.sql")) t.add("exec.php.sql.sql");
        if (l.contains("wp-content/uploads/run.php.sql.sql")) t.add("run.php.sql.sql");
        if (l.contains("wp-content/uploads/terminal.php.sql.sql")) t.add("terminal.php.sql.sql");
        if (l.contains("wp-content/uploads/filemanager.php.sql.sql")) t.add("filemanager.php.sql.sql");
        if (l.contains("wp-content/uploads/elfinder.sql.sql")) t.add("elfinder.sql.sql");
        if (l.contains("wp-content/uploads/kcfinder.sql.sql")) t.add("kcfinder.sql.sql");
        if (l.contains("wp-content/uploads/tinymce.sql.sql")) t.add("tinymce.sql.sql");
        if (l.contains("wp-content/uploads/ckeditor.sql.sql")) t.add("ckeditor.sql.sql");
        if (l.contains("wp-content/uploads/fckeditor.sql.sql")) t.add("fckeditor.sql.sql");
        if (l.contains("wp-content/uploads/editor.sql.sql")) t.add("editor.sql.sql");
        return t.isEmpty() ? null : TextUtils.join(" · ", t);
    }

    // ============================================== 3 NUCLEI-CLASS TEMPLATES
    static final String[][] TEMPLATES = {
            // {id, severity, method, path, matchers(comma-sep), description}
            {"misconfig-git", "info", "GET", "/.git/HEAD", "200:ref:", "Git repository exposed"},
            {"misconfig-env", "high", "GET", "/.env", "200:APP_KEY=,200:DB_PASSWORD=,200:SECRET=", ".env file exposed"},
            {"misconfig-env-local", "high", "GET", "/.env.local", "200:", ".env.local exposed"},
            {"misconfig-env-backup", "high", "GET", "/.env.backup", "200:", ".env.backup exposed"},
            {"misconfig-svn", "info", "GET", "/.svn/entries", "200:", "SVN metadata exposed"},
            {"misconfig-dsstore", "info", "GET", "/.DS_Store", "200:", "macOS .DS_Store exposed"},
            {"misconfig-htaccess", "info", "GET", "/.htaccess", "200:", "Apache .htaccess exposed"},
            {"misconfig-htpasswd", "high", "GET", "/.htpasswd", "200:", "Apache .htpasswd exposed"},
            {"misconfig-webconfig", "info", "GET", "/web.config", "200:", "IIS web.config exposed"},
            {"misconfig-phpinfo", "medium", "GET", "/phpinfo.php", "200:phpinfo(),200:PHP Version", "phpinfo() exposed"},
            {"misconfig-info", "medium", "GET", "/info.php", "200:phpinfo(),200:PHP Version", "info.php exposed"},
            {"misconfig-test", "medium", "GET", "/test.php", "200:", "test.php exposed"},
            {"misconfig-actuator", "high", "GET", "/actuator", "200:status,200:_links", "Spring Actuator exposed"},
            {"misconfig-actuator-env", "high", "GET", "/actuator/env", "200:propertySources", "Actuator /env exposed"},
            {"misconfig-actuator-health", "info", "GET", "/actuator/health", "200:status", "Actuator /health exposed"},
            {"misconfig-actuator-mappings", "medium", "GET", "/actuator/mappings", "200:mappings", "Actuator /mappings exposed"},
            {"misconfig-actuator-beans", "medium", "GET", "/actuator/beans", "200:contexts", "Actuator /beans exposed"},
            {"misconfig-actuator-configprops", "high", "GET", "/actuator/configprops", "200:contexts", "Actuator /configprops exposed"},
            {"misconfig-actuator-loggers", "medium", "GET", "/actuator/loggers", "200:levels", "Actuator /loggers exposed"},
            {"misconfig-actuator-heapdump", "critical", "GET", "/actuator/heapdump", "200:", "Actuator heapdump exposed"},
            {"misconfig-jolokia", "high", "GET", "/jolokia", "200:type=version", "Jolokia exposed"},
            {"misconfig-jolokia-list", "high", "GET", "/jolokia/list", "200:", "Jolokia list exposed"},
            {"misconfig-manager", "high", "GET", "/manager/html", "200:Tomcat,401:Manager", "Tomcat manager exposed"},
            {"misconfig-host-manager", "medium", "GET", "/host-manager/html", "200:Host,401:Manager", "Tomcat host-manager exposed"},
            {"misconfig-jmx-console", "high", "GET", "/jmx-console/", "200:JBoss,200:Web Console", "JBoss JMX console exposed"},
            {"misconfig-web-console", "high", "GET", "/web-console/", "200:", "JBoss web-console exposed"},
            {"misconfig-solr", "high", "GET", "/solr/", "200:Solr", "Solr admin exposed"},
            {"misconfig-solr-admin", "high", "GET", "/solr/admin/", "200:Solr", "Solr admin exposed"},
            {"misconfig-elasticsearch", "critical", "GET", "/_cluster/health", "200:cluster_name", "Elasticsearch exposed"},
            {"misconfig-es-indices", "high", "GET", "/_cat/indices", "200:", "ES indices exposed"},
            {"misconfig-redis", "critical", "TCP", "6379", "+PONG", "Redis no-auth (PING→PONG)"},
            {"misconfig-mongodb", "high", "TCP", "27017", "", "MongoDB port open"},
            {"misconfig-docker", "critical", "GET", "/version", "200:ApiVersion", "Docker API exposed"},
            {"misconfig-docker-2375", "critical", "TCP", "2375", "", "Docker API no-TLS"},
            {"misconfig-kibana", "medium", "GET", "/app/kibana", "200:Kibana", "Kibana exposed"},
            {"misconfig-grafana", "medium", "GET", "/login", "200:Grafana", "Grafana login exposed"},
            {"misconfig-prometheus", "medium", "GET", "/graph", "200:Prometheus", "Prometheus exposed"},
            {"misconfig-jenkins", "high", "GET", "/login", "200:Jenkins", "Jenkins exposed"},
            {"misconfig-jenkins-script", "critical", "GET", "/script", "200:Groovy", "Jenkins script console"},
            {"misconfig-gitblit", "high", "GET", "/", "200:Gitblit", "Gitblit exposed"},
            {"misconfig-gogs", "high", "GET", "/", "200:Gogs", "Gogs exposed"},
            {"misconfig-gitea", "high", "GET", "/", "200:Gitea", "Gitea exposed"},
            {"misconfig-portainer", "high", "GET", "/", "200:Portainer", "Portainer exposed"},
            {"misconfig-traefik", "medium", "GET", "/", "200:Traefik", "Traefik dashboard"},
            {"misconfig-minio", "high", "GET", "/minio/login", "200:MinIO", "MinIO console exposed"},
            {"misconfig-nacos", "high", "GET", "/nacos", "200:Nacos", "Nacos exposed"},
            {"misconfig-webmin", "high", "GET", "/", "200:Webmin", "Webmin exposed"},
            {"misconfig-phpmyadmin", "high", "GET", "/phpmyadmin/", "200:phpMyAdmin", "phpMyAdmin exposed"},
            {"misconfig-pma", "high", "GET", "/pma/", "200:phpMyAdmin", "phpMyAdmin (pma) exposed"},
            {"misconfig-adminer", "high", "GET", "/adminer.php", "200:Adminer", "Adminer exposed"},
            {"misconfig-cpanel", "high", "GET", "/", "200:cPanel", "cPanel exposed"},
            {"misconfig-webmail", "medium", "GET", "/webmail", "200:webmail", "Webmail exposed"},
            {"misconfig-roundcube", "medium", "GET", "/roundcube/", "200:Roundcube", "Roundcube exposed"},
            {"misconfig-owa", "high", "GET", "/owa/", "200:Outlook", "Exchange OWA exposed"},
            {"misconfig-ecp", "high", "GET", "/ecp/", "200:Exchange", "Exchange ECP exposed"},
            {"misconfig-autodiscover", "info", "GET", "/autodiscover/autodiscover.xml", "200:", "Autodiscover exposed"},
            {"misconfig-ews", "info", "GET", "/ews/exchange.asmx", "200:", "EWS exposed"},
            {"misconfig-sonarqube", "medium", "GET", "/", "200:SonarQube", "SonarQube exposed"},
            {"misconfig-nexus", "medium", "GET", "/", "200:Nexus", "Nexus exposed"},
            {"misconfig-artifactory", "medium", "GET", "/", "200:Artifactory", "Artifactory exposed"},
            {"misconfig-harbor", "high", "GET", "/", "200:Harbor", "Harbor registry exposed"},
            {"misconfig-registry", "high", "GET", "/v2/_catalog", "200:repositories", "Docker registry exposed"},
            {"misconfig-vault", "high", "GET", "/ui/", "200:Vault", "Vault UI exposed"},
            {"misconfig-consul", "medium", "GET", "/ui/", "200:Consul", "Consul UI exposed"},
            {"misconfig-nomad", "medium", "GET", "/ui/", "200:Nomad", "Nomad UI exposed"},
            {"misconfig-keycloak", "high", "GET", "/auth/", "200:Keycloak", "Keycloak exposed"},
            {"misconfig-authentik", "medium", "GET", "/if/flow", "200:authentik", "Authentik exposed"},
            {"misconfig-cas", "info", "GET", "/cas/login", "200:CAS", "CAS login exposed"},
            {"misconfig-shibboleth", "info", "GET", "/Shibboleth.sso", "200:", "Shibboleth exposed"},
            {"misconfig-simplesaml", "info", "GET", "/simplesaml/", "200:SimpleSAML", "SimpleSAMLphp exposed"},
            {"misconfig-guacamole", "medium", "GET", "/guacamole/", "200:Guacamole", "Guacamole exposed"},
            {"misconfig-jumpserver", "high", "GET", "/", "200:JumpServer", "JumpServer exposed"},
            {"misconfig-webmin-2", "high", "GET", "/session_login.cgi", "200:Webmin", "Webmin login exposed"},
            {"misconfig-tomcat-docs", "info", "GET", "/docs/", "200:Tomcat Documentation", "Tomcat docs exposed"},
            {"misconfig-tomcat-examples", "medium", "GET", "/examples/", "200:Tomcat Examples", "Tomcat examples exposed"},
            {"misconfig-server-status", "medium", "GET", "/server-status", "200:Apache Server Status", "Apache server-status exposed"},
            {"misconfig-server-info", "medium", "GET", "/server-info", "200:Server Information", "Apache server-info exposed"},
            {"misconfig-balancer", "info", "GET", "/balancer-manager", "200:Balancer", "Apache balancer-manager"},
            {"misconfig-phpsysinfo", "info", "GET", "/phpsysinfo/", "200:phpSysInfo", "phpSysInfo exposed"},
            {"misconfig-awstats", "info", "GET", "/awstats/", "200:AWStats", "AWStats exposed"},
            {"misconfig-webalizer", "info", "GET", "/webalizer/", "200:Webalizer", "Webalizer exposed"},
            {"misconfig-elmah", "medium", "GET", "/elmah.axd", "200:Error Log", "ELMAH exposed"},
            {"misconfig-trace", "medium", "GET", "/trace.axd", "200:Application Trace", "ASP.NET trace exposed"},
            {"misconfig-gwt", "info", "GET", "/gwt-rpc", "200:", "GWT-RPC exposed"},
            {"misconfig-struts", "high", "GET", "/struts/", "200:", "Struts exposed"},
            {"misconfig-jsf", "info", "GET", "/javax.faces.resource", "200:", "JSF resource exposed"},
            {"misconfig-primefaces", "info", "GET", "/primefaces", "200:", "PrimeFaces exposed"},
            {"misconfig-backbone", "info", "GET", "/", "200:Backbone", "Backbone.js detected"},
            {"misconfig-ember", "info", "GET", "/", "200:Ember", "Ember.js detected"},
            {"misconfig-angular", "info", "GET", "/", "200:ng-version", "Angular detected"},
            {"misconfig-react", "info", "GET", "/", "200:react", "React detected"},
            {"misconfig-vue", "info", "GET", "/", "200:vue", "Vue detected"},
            {"misconfig-svelte", "info", "GET", "/", "200:svelte", "Svelte detected"},
            {"misconfig-next", "info", "GET", "/", "200:__next", "Next.js detected"},
            {"misconfig-nuxt", "info", "GET", "/", "200:__nuxt", "Nuxt detected"},
            {"misconfig-gatsby", "info", "GET", "/", "200:gatsby", "Gatsby detected"},
            {"misconfig-astro", "info", "GET", "/", "200:astro", "Astro detected"},
            {"misconfig-remix", "info", "GET", "/", "200:remix", "Remix detected"},
            {"misconfig-solid", "info", "GET", "/", "200:solid", "Solid detected"},
            {"misconfig-sveltekit", "info", "GET", "/", "200:sveltekit", "SvelteKit detected"},
            {"misconfig-qwik", "info", "GET", "/", "200:qwik", "Qwik detected"},
            {"misconfig-marko", "info", "GET", "/", "200:marko", "Marko detected"},
            {"misconfig-jquery", "info", "GET", "/", "200:jquery", "jQuery detected"},
            {"misconfig-prototype", "info", "GET", "/", "200:prototype", "Prototype.js detected"},
            {"misconfig-mootools", "info", "GET", "/", "200:mootools", "MooTools detected"},
            {"misconfig-dojo", "info", "GET", "/", "200:dojo", "Dojo detected"},
            {"misconfig-yui", "info", "GET", "/", "200:yui", "YUI detected"},
            {"misconfig-extjs", "info", "GET", "/", "200:extjs", "Ext JS detected"},
            {"misconfig-bootstrap", "info", "GET", "/", "200:bootstrap", "Bootstrap detected"},
            {"misconfig-foundation", "info", "GET", "/", "200:foundation", "Foundation detected"},
            {"misconfig-bulma", "info", "GET", "/", "200:bulma", "Bulma detected"},
            {"misconfig-tailwind", "info", "GET", "/", "200:tailwind", "Tailwind detected"},
            {"misconfig-material", "info", "GET", "/", "200:material", "Material detected"},
            {"misconfig-antd", "info", "GET", "/", "200:antd", "Ant Design detected"},
            {"misconfig-chakra", "info", "GET", "/", "200:chakra", "Chakra UI detected"},
            {"misconfig-mantine", "info", "GET", "/", "200:mantine", "Mantine detected"},
            {"misconfig-radix", "info", "GET", "/", "200:radix", "Radix detected"},
            {"misconfig-shadcn", "info", "GET", "/", "200:shadcn", "shadcn/ui detected"},
            {"misconfig-daisyui", "info", "GET", "/", "200:daisyui", "daisyUI detected"},
            {"misconfig-flowbite", "info", "GET", "/", "200:flowbite", "Flowbite detected"},
            {"misconfig-vuetify", "info", "GET", "/", "200:vuetify", "Vuetify detected"},
            {"misconfig-quasar", "info", "GET", "/", "200:quasar", "Quasar detected"},
            {"misconfig-element", "info", "GET", "/", "200:element", "Element detected"},
            {"misconfig-naive", "info", "GET", "/", "200:naive", "Naive UI detected"},
            {"misconfig-arco", "info", "GET", "/", "200:arco", "Arco detected"},
            {"misconfig-tdesign", "info", "GET", "/", "200:tdesign", "TDesign detected"},
            {"misconfig-vant", "info", "GET", "/", "200:vant", "Vant detected"},
            {"misconfig-uniapp", "info", "GET", "/", "200:uniapp", "uni-app detected"},
            {"misconfig-taro", "info", "GET", "/", "200:taro", "Taro detected"},
            {"misconfig-flutter", "info", "GET", "/", "200:flutter", "Flutter detected"},
            {"misconfig-react-native", "info", "GET", "/", "200:react-native", "React Native detected"},
            {"misconfig-ionic", "info", "GET", "/", "200:ionic", "Ionic detected"},
            {"misconfig-cordova", "info", "GET", "/", "200:cordova", "Cordova detected"},
            {"misconfig-capacitor", "info", "GET", "/", "200:capacitor", "Capacitor detected"},
            {"misconfig-electron", "info", "GET", "/", "200:electron", "Electron detected"},
            {"misconfig-nwjs", "info", "GET", "/", "200:nw.js", "NW.js detected"},
            {"misconfig-tauri", "info", "GET", "/", "200:tauri", "Tauri detected"},
            {"misconfig-cef", "info", "GET", "/", "200:cef", "CEF detected"},
            {"misconfig-phpmyadmin-2", "high", "GET", "/phpmyadmin/index.php", "200:phpMyAdmin", "phpMyAdmin index exposed"},
            {"misconfig-myadmin", "high", "GET", "/myadmin/", "200:phpMyAdmin", "myadmin exposed"},
            {"misconfig-mysqladmin", "high", "GET", "/mysqladmin/", "200:phpMyAdmin", "mysqladmin exposed"},
            {"misconfig-adminer-2", "high", "GET", "/adminer/", "200:Adminer", "Adminer directory exposed"},
            {"misconfig-sqlbuddy", "high", "GET", "/sqlbuddy/", "200:SQL Buddy", "SQL Buddy exposed"},
            {"misconfig-websql", "high", "GET", "/websql/", "200:Web SQL", "Web SQL exposed"},
            {"misconfig-rapid7", "medium", "GET", "/", "200:Rapid7", "Rapid7 exposed"},
            {"misconfig-nexpose", "medium", "GET", "/", "200:Nexpose", "Nexpose exposed"},
            {"misconfig-nessus", "high", "GET", "/", "200:Nessus", "Nessus exposed"},
            {"misconfig-tenable", "medium", "GET", "/", "200:Tenable", "Tenable exposed"},
            {"misconfig-securitycenter", "high", "GET", "/", "200:SecurityCenter", "SecurityCenter exposed"},
            {"misconfig-openvas", "medium", "GET", "/", "200:OpenVAS", "OpenVAS exposed"},
            {"misconfig-gvm", "medium", "GET", "/", "200:GVM", "GVM exposed"},
            {"misconfig-gvmd", "medium", "GET", "/", "200:gvmd", "gvmd exposed"},
            {"misconfig-qualys", "medium", "GET", "/", "200:Qualys", "Qualys exposed"},
            {"misconfig-guardian", "medium", "GET", "/", "200:Guardian", "Guardian exposed"},
            {"misconfig-acunetix", "medium", "GET", "/", "200:Acunetix", "Acunetix exposed"},
            {"misconfig-netsparker", "medium", "GET", "/", "200:Netsparker", "Netsparker exposed"},
            {"misconfig-invicti", "medium", "GET", "/", "200:Invicti", "Invicti exposed"},
            {"misconfig-appspider", "medium", "GET", "/", "200:AppSpider", "AppSpider exposed"},
            {"misconfig-webinspect", "medium", "GET", "/", "200:WebInspect", "WebInspect exposed"},
            {"misconfig-burp", "medium", "GET", "/", "200:Burp", "Burp exposed"},
            {"misconfig-collaborator", "medium", "GET", "/", "200:Collaborator", "Collaborator exposed"},
            {"misconfig-bapps", "medium", "GET", "/", "200:BApps", "BApps exposed"},
            {"misconfig-zap", "medium", "GET", "/", "200:ZAP", "ZAP exposed"},
            {"misconfig-spider", "medium", "GET", "/", "200:Spider", "Spider exposed"},
            {"misconfig-activescan", "medium", "GET", "/", "200:ActiveScan", "ActiveScan exposed"},
            {"misconfig-w3af", "medium", "GET", "/", "200:w3af", "w3af exposed"},
            {"misconfig-plugins", "medium", "GET", "/", "200:plugins", "plugins exposed"},
            {"misconfig-infrastructure", "medium", "GET", "/", "200:infrastructure", "infrastructure exposed"},
            {"misconfig-arachni", "medium", "GET", "/", "200:Arachni", "Arachni exposed"},
            {"misconfig-arachni-ui", "medium", "GET", "/", "200:Arachni UI", "Arachni UI exposed"},
            {"misconfig-skipfish", "medium", "GET", "/", "200:Skipfish", "Skipfish exposed"},
            {"misconfig-session", "medium", "GET", "/", "200:session", "session exposed"},
            {"misconfig-wpscan", "medium", "GET", "/", "200:WPScan", "WPScan exposed"},
            {"misconfig-wp-vulndb", "medium", "GET", "/", "200:WPVulnDB", "WPVulnDB exposed"},
            {"misconfig-joomscan", "medium", "GET", "/", "200:Joomscan", "Joomscan exposed"},
            {"misconfig-joomla", "medium", "GET", "/", "200:Joomla", "Joomla exposed"},
            {"misconfig-droopescan", "medium", "GET", "/", "200:Droopescan", "Droopescan exposed"},
            {"misconfig-drupal", "medium", "GET", "/", "200:Drupal", "Drupal exposed"},
            {"misconfig-magescan", "medium", "GET", "/", "200:Magescan", "Magescan exposed"},
            {"misconfig-magento", "medium", "GET", "/", "200:Magento", "Magento exposed"},
            {"misconfig-shopware", "medium", "GET", "/", "200:Shopware", "Shopware exposed"},
            {"misconfig-typo3", "medium", "GET", "/", "200:TYPO3", "TYPO3 exposed"},
            {"misconfig-contao", "medium", "GET", "/", "200:Contao", "Contao exposed"},
            {"misconfig-concrete5", "medium", "GET", "/", "200:Concrete5", "Concrete5 exposed"},
            {"misconfig-craft", "medium", "GET", "/", "200:Craft", "Craft exposed"},
            {"misconfig-statamic", "medium", "GET", "/", "200:Statamic", "Statamic exposed"},
            {"misconfig-ghost", "medium", "GET", "/", "200:Ghost", "Ghost exposed"},
            {"misconfig-hugo", "info", "GET", "/", "200:Hugo", "Hugo detected"},
            {"misconfig-jekyll", "info", "GET", "/", "200:Jekyll", "Jekyll detected"},
            {"misconfig-hexo", "info", "GET", "/", "200:Hexo", "Hexo detected"},
            {"misconfig-hexo-admin", "info", "GET", "/", "200:Hexo Admin", "Hexo Admin detected"},
            {"misconfig-gridsome", "info", "GET", "/", "200:Gridsome", "Gridsome detected"},
            {"misconfig-vuepress", "info", "GET", "/", "200:VuePress", "VuePress detected"},
            {"misconfig-docusaurus", "info", "GET", "/", "200:Docusaurus", "Docusaurus detected"},
            {"misconfig-gitbook", "info", "GET", "/", "200:GitBook", "GitBook detected"},
            {"misconfig-mkdocs", "info", "GET", "/", "200:MkDocs", "MkDocs detected"},
            {"misconfig-sphinx", "info", "GET", "/", "200:Sphinx", "Sphinx detected"},
            {"misconfig-readthedocs", "info", "GET", "/", "200:ReadTheDocs", "ReadTheDocs detected"},
            {"misconfig-rtfd", "info", "GET", "/", "200:Read the Docs", "Read the Docs detected"},
            {"misconfig-gitlab-pages", "info", "GET", "/", "200:GitLab Pages", "GitLab Pages detected"},
            {"misconfig-netlify", "info", "GET", "/", "200:Netlify", "Netlify detected"},
            {"misconfig-vercel", "info", "GET", "/", "200:Vercel", "Vercel detected"},
            {"misconfig-cloudflare-pages", "info", "GET", "/", "200:Cloudflare Pages", "Cloudflare Pages detected"},
            {"misconfig-firebase", "info", "GET", "/", "200:Firebase", "Firebase detected"},
            {"misconfig-appspot", "info", "GET", "/", "200:App Engine", "App Engine detected"},
            {"misconfig-herokuapp", "info", "GET", "/", "200:Heroku", "Heroku detected"},
            {"misconfig-render", "info", "GET", "/", "200:Render", "Render detected"},
            {"misconfig-railway", "info", "GET", "/", "200:Railway", "Railway detected"},
            {"misconfig-fly", "info", "GET", "/", "200:Fly.io", "Fly.io detected"},
            {"misconfig-replit", "info", "GET", "/", "200:Replit", "Replit detected"},
            {"misconfig-glitch", "info", "GET", "/", "200:Glitch", "Glitch detected"},
            {"misconfig-codepen", "info", "GET", "/", "200:CodePen", "CodePen detected"},
            {"misconfig-jsfiddle", "info", "GET", "/", "200:JSFiddle", "JSFiddle detected"},
            {"misconfig-stackblitz", "info", "GET", "/", "200:StackBlitz", "StackBlitz detected"},
            {"misconfig-codesandbox", "info", "GET", "/", "200:CodeSandbox", "CodeSandbox detected"},
            {"misconfig-jsitor", "info", "GET", "/", "200:Jsitor", "Jsitor detected"},
            {"misconfig-playground", "info", "GET", "/", "200:Playground", "Playground detected"},
            {"misconfig-eval-stdin", "critical", "GET", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "200:", "PHPUnit eval-stdin RCE vector"},
            {"misconfig-phpunit", "high", "GET", "/vendor/phpunit/phpunit", "200:", "PHPUnit vendor exposed"},
            {"misconfig-php-lib", "info", "GET", "/php_lib", "200:", "php_lib exposed"},
            {"misconfig-mylib", "info", "GET", "/mylib", "200:", "mylib exposed"},
            {"misconfig-my-lib", "info", "GET", "/my_lib", "200:", "my_lib exposed"},
            {"misconfig-includes-zip", "info", "GET", "/includes/zip", "200:", "includes/zip exposed"},
            {"misconfig-includes-func", "info", "GET", "/includes/func", "200:", "includes/func exposed"},
            {"misconfig-data-sqlite", "info", "GET", "/data/sqlite", "200:", "data/sqlite exposed"},
            {"misconfig-data-cache", "info", "GET", "/data/cache", "200:", "data/cache exposed"},
            {"misconfig-template-c", "info", "GET", "/template_c", "200:", "template_c exposed"},
            {"misconfig-templates-c", "info", "GET", "/templates_c", "200:", "templates_c exposed"},
            {"misconfig-compiled", "info", "GET", "/compiled", "200:", "compiled exposed"},
            {"misconfig-smarty", "info", "GET", "/smarty", "200:", "Smarty exposed"},
            {"misconfig-cache-smarty", "info", "GET", "/cache/smarty", "200:", "Smarty cache exposed"},
            {"misconfig-cache-twig", "info", "GET", "/cache/twig", "200:", "Twig cache exposed"},
            {"misconfig-var-cache", "info", "GET", "/var/cache", "200:", "var/cache exposed"},
            {"misconfig-var-log", "info", "GET", "/var/log", "200:", "var/log exposed"},
            {"misconfig-storage-framework", "info", "GET", "/storage/framework", "200:", "storage/framework exposed"},
            {"misconfig-storage-logs", "info", "GET", "/storage/logs", "200:", "storage/logs exposed"},
            {"misconfig-bootstrap-cache", "info", "GET", "/bootstrap/cache", "200:", "bootstrap/cache exposed"},
            {"misconfig-wp-content-cache", "info", "GET", "/wp-content/cache", "200:", "wp-content/cache exposed"},
            {"misconfig-wp-content-upgrade", "info", "GET", "/wp-content/upgrade", "200:", "wp-content/upgrade exposed"},
            {"misconfig-wp-content-mu-plugins", "info", "GET", "/wp-content/mu-plugins", "200:", "wp-content/mu-plugins exposed"},
            {"misconfig-wp-content-popup", "info", "GET", "/wp-content/PopUp", "200:", "wp-content/PopUp exposed"},
            {"misconfig-wp-content-force-download", "info", "GET", "/wp-content/force-download", "200:", "wp-content/force-download exposed"},
            {"misconfig-wp-admin-setup-config", "medium", "GET", "/wp-admin/setup-config.php", "200:", "wp-admin/setup-config.php exposed"},
            {"misconfig-wp-admin-install", "medium", "GET", "/wp-admin/install.php", "200:", "wp-admin/install.php exposed"},
            {"misconfig-wp-links-opml", "info", "GET", "/wp-links-opml.php", "200:", "wp-links-opml.php exposed"},
            {"misconfig-wp-cron", "info", "GET", "/wp-cron.php", "200:", "wp-cron.php exposed"},
            {"misconfig-wp-signup", "info", "GET", "/wp-signup.php", "200:", "wp-signup.php exposed"},
            {"misconfig-wp-activate", "info", "GET", "/wp-activate.php", "200:", "wp-activate.php exposed"},
            {"misconfig-wp-comments-post", "info", "GET", "/wp-comments-post.php", "200:", "wp-comments-post.php exposed"},
            {"misconfig-xmlrpc", "medium", "GET", "/xmlrpc.php", "200:XML-RPC", "xmlrpc.php exposed"},
            {"misconfig-wp-json-oembed", "info", "GET", "/wp-json/oembed", "200:", "wp-json/oembed exposed"},
            {"misconfig-wp-json-v2", "info", "GET", "/wp-json/wp/v2", "200:", "wp-json/wp/v2 exposed"},
            {"misconfig-wp-json-pages", "info", "GET", "/wp-json/wp/v2/pages", "200:", "wp-json/wp/v2/pages exposed"},
            {"misconfig-wp-json-posts", "info", "GET", "/wp-json/wp/v2/posts", "200:", "wp-json/wp/v2/posts exposed"},
            {"misconfig-wp-json-media", "info", "GET", "/wp-json/wp/v2/media", "200:", "wp-json/wp/v2/media exposed"},
            {"misconfig-wp-json-categories", "info", "GET", "/wp-json/wp/v2/categories", "200:", "wp-json/wp/v2/categories exposed"},
            {"misconfig-rest-route-users", "medium", "GET", "/?rest_route=/wp/v2/users", "200:", "WP users via rest_route"},
            {"misconfig-author-enum", "medium", "GET", "/?author=1", "200:,301:", "Author enumeration ?author=1"},
            {"misconfig-author-2", "medium", "GET", "/?author=2", "200:,301:", "Author enumeration ?author=2"},
            {"misconfig-author-3", "medium", "GET", "/?author=3", "200:,301:", "Author enumeration ?author=3"},
            {"misconfig-feed", "info", "GET", "/feed/", "200:", "RSS feed exposed"},
            {"misconfig-comments-feed", "info", "GET", "/comments/feed/", "200:", "Comments feed exposed"},
            {"misconfig-search-param", "info", "GET", "/?s=", "200:", "Search parameter exposed"},
            {"misconfig-p1", "info", "GET", "/?p=1", "200:", "?p=1 exposed"},
            {"misconfig-page-id-1", "info", "GET", "/?page_id=1", "200:", "?page_id=1 exposed"},
            {"misconfig-cat-1", "info", "GET", "/?cat=1", "200:", "?cat=1 exposed"},
            {"misconfig-tag-test", "info", "GET", "/?tag=test", "200:", "?tag=test exposed"},
            {"misconfig-cf7", "info", "GET", "/wp-content/plugins/contact-form-7", "200:", "Contact Form 7 exposed"},
            {"misconfig-woocommerce", "info", "GET", "/wp-content/plugins/woocommerce", "200:", "WooCommerce exposed"},
            {"misconfig-elementor", "info", "GET", "/wp-content/plugins/elementor", "200:", "Elementor exposed"},
            {"misconfig-yoast", "info", "GET", "/wp-content/plugins/yoast-seo", "200:", "Yoast SEO exposed"},
            {"misconfig-wordfence", "info", "GET", "/wp-content/plugins/wordfence", "200:", "Wordfence exposed"},
            {"misconfig-akismet", "info", "GET", "/wp-content/plugins/akismet", "200:", "Akismet exposed"},
            {"misconfig-jetpack", "info", "GET", "/wp-content/plugins/jetpack", "200:", "Jetpack exposed"},
            {"misconfig-updraftplus", "info", "GET", "/wp-content/plugins/updraftplus", "200:", "UpdraftPlus exposed"},
            {"misconfig-wp-super-cache", "info", "GET", "/wp-content/plugins/wp-super-cache", "200:", "WP Super Cache exposed"},
            {"misconfig-w3-total-cache", "info", "GET", "/wp-content/plugins/w3-total-cache", "200:", "W3 Total Cache exposed"},
            {"misconfig-aio-seo", "info", "GET", "/wp-content/plugins/all-in-one-seo", "200:", "All in One SEO exposed"},
            {"misconfig-site-kit", "info", "GET", "/wp-content/plugins/google-site-kit", "200:", "Google Site Kit exposed"},
            {"misconfig-smtp", "info", "GET", "/wp-content/plugins/smtp", "200:", "WP Mail SMTP exposed"},
            {"misconfig-rrssl", "info", "GET", "/wp-content/plugins Really-Really-Simple-SSL", "200:", "Really Really Simple SSL exposed"},
            {"misconfig-theme-2024", "info", "GET", "/wp-content/themes/twentytwentyfour", "200:", "Twenty Twenty-Four exposed"},
            {"misconfig-theme-2023", "info", "GET", "/wp-content/themes/twentytwentythree", "200:", "Twenty Twenty-Three exposed"},
            {"misconfig-theme-2022", "info", "GET", "/wp-content/themes/twentytwentytwo", "200:", "Twenty Twenty-Two exposed"},
            {"misconfig-theme-astra", "info", "GET", "/wp-content/themes/astra", "200:", "Astra exposed"},
            {"misconfig-theme-divi", "info", "GET", "/wp-content/themes/divi", "200:", "Divi exposed"},
            {"misconfig-theme-avada", "info", "GET", "/wp-content/themes/avada", "200:", "Avada exposed"},
            {"misconfig-theme-enfold", "info", "GET", "/wp-content/themes/enfold", "200:", "Enfold exposed"},
            {"misconfig-theme-flatsome", "info", "GET", "/wp-content/themes/flatsome", "200:", "Flatsome exposed"},
            {"misconfig-theme-storefront", "info", "GET", "/wp-content/themes/storefront", "200:", "Storefront exposed"},
            {"misconfig-theme-hello-elementor", "info", "GET", "/wp-content/themes/hello-elementor", "200:", "Hello Elementor exposed"},
            {"misconfig-theme-neve", "info", "GET", "/wp-content/themes/neve", "200:", "Neve exposed"},
            {"misconfig-theme-oceanwp", "info", "GET", "/wp-content/themes/oceanwp", "200:", "OceanWP exposed"},
            {"misconfig-theme-kadence", "info", "GET", "/wp-content/themes/kadence", "200:", "Kadence exposed"},
            {"misconfig-theme-generatepress", "info", "GET", "/wp-content/themes/generatepress", "200:", "GeneratePress exposed"},
            {"misconfig-theme-genesis", "info", "GET", "/wp-content/themes/genesis", "200:", "Genesis exposed"},
            {"misconfig-theme-starter", "info", "GET", "/wp-content/themes/starter", "200:", "Starter exposed"},
            {"misconfig-jquery-wp", "info", "GET", "/wp-includes/js/jquery/jquery.min.js", "200:", "jQuery (WP) exposed"},
            {"misconfig-wp-embed", "info", "GET", "/wp-includes/js/wp-embed.min.js", "200:", "wp-embed exposed"},
            {"misconfig-block-library", "info", "GET", "/wp-includes/css/dist/block-library/style.min.css", "200:", "block-library exposed"},
            {"misconfig-wp-login-css", "info", "GET", "/wp-admin/css/login.min.css", "200:", "wp-login.css exposed"},
            {"misconfig-wp-admin-js", "info", "GET", "/wp-admin/js/common.min.js", "200:", "wp-admin.js exposed"},
            {"misconfig-wpforms", "info", "GET", "/wp-content/uploads/wpforms", "200:", "WPForms uploads exposed"},
            {"misconfig-elementor-uploads", "info", "GET", "/wp-content/uploads/elementor", "200:", "Elementor uploads exposed"},
            {"misconfig-woo-uploads", "info", "GET", "/wp-content/uploads/woocommerce_uploads", "200:", "WooCommerce uploads exposed"},
            {"misconfig-wc-logs", "info", "GET", "/wp-content/uploads/wc-logs", "200:", "WooCommerce logs exposed"},
            {"misconfig-simply-static", "info", "GET", "/wp-content/uploads/simply-static", "200:", "Simply Static exposed"},
            {"misconfig-wp-statistics", "info", "GET", "/wp-content/uploads/wp-statistics", "200:", "WP Statistics exposed"},
            {"misconfig-td-smarty", "info", "GET", "/wp-content/uploads/td_smarty", "200:", "td_smarty exposed"},
            {"misconfig-essential-addons", "info", "GET", "/wp-content/uploads/essential-addons", "200:", "Essential Addons exposed"},
            {"misconfig-rank-math", "info", "GET", "/wp-content/uploads/rank-math", "200:", "Rank Math exposed"},
            {"misconfig-slimstat", "info", "GET", "/wp-content/uploads/slimstat", "200:", "Slimstat exposed"},
            {"misconfig-shortcodes", "info", "GET", "/wp-content/uploads/shortcodes", "200:", "shortcodes exposed"},
            {"misconfig-custom-css-js", "info", "GET", "/wp-content/uploads/custom-css-js", "200:", "Custom CSS JS exposed"},
            {"misconfig-code-snippets", "info", "GET", "/wp-content/uploads/code-snippets", "200:", "Code Snippets exposed"},
            {"misconfig-coming-soon", "info", "GET", "/wp-content/uploads/coming-soon", "200:", "Coming Soon exposed"},
            {"misconfig-maintenance", "info", "GET", "/wp-content/uploads/maintenance", "200:", "Maintenance exposed"},
            {"misconfig-under-construction", "info", "GET", "/wp-content/uploads/under-construction", "200:", "Under Construction exposed"},
            {"misconfig-construction", "info", "GET", "/wp-content/uploads/construction", "200:", "Construction exposed"},
            {"misconfig-soon", "info", "GET", "/wp-content/uploads/soon", "200:", "Soon exposed"},
            {"misconfig-placeholder", "info", "GET", "/wp-content/uploads/placeholder", "200:", "Placeholder exposed"},
            {"misconfig-temp", "info", "GET", "/wp-content/uploads/temp", "200:", "temp exposed"},
            {"misconfig-backup", "info", "GET", "/wp-content/uploads/backup", "200:", "backup exposed"},
            {"misconfig-dump", "info", "GET", "/wp-content/uploads/dump", "200:", "dump exposed"},
            {"misconfig-sql", "info", "GET", "/wp-content/uploads/sql", "200:", "sql exposed"},
            {"misconfig-db", "info", "GET", "/wp-content/uploads/db", "200:", "db exposed"},
            {"misconfig-log", "info", "GET", "/wp-content/uploads/log", "200:", "log exposed"},
            {"misconfig-logs", "info", "GET", "/wp-content/uploads/logs", "200:", "logs exposed"},
            {"misconfig-error", "info", "GET", "/wp-content/uploads/error", "200:", "error exposed"},
            {"misconfig-debug", "info", "GET", "/wp-content/uploads/debug", "200:", "debug exposed"},
            {"misconfig-test", "info", "GET", "/wp-content/uploads/test", "200:", "test exposed"},
            {"misconfig-dev", "info", "GET", "/wp-content/uploads/dev", "200:", "dev exposed"},
            {"misconfig-staging", "info", "GET", "/wp-content/uploads/staging", "200:", "staging exposed"},
            {"misconfig-old", "info", "GET", "/wp-content/uploads/old", "200:", "old exposed"},
            {"misconfig-new", "info", "GET", "/wp-content/uploads/new", "200:", "new exposed"},
            {"misconfig-site", "info", "GET", "/wp-content/uploads/site", "200:", "site exposed"},
            {"misconfig-www", "info", "GET", "/wp-content/uploads/www", "200:", "www exposed"},
            {"misconfig-html", "info", "GET", "/wp-content/uploads/html", "200:", "html exposed"},
            {"misconfig-php", "info", "GET", "/wp-content/uploads/php", "200:", "php exposed"},
            {"misconfig-inc", "info", "GET", "/wp-content/uploads/inc", "200:", "inc exposed"},
            {"misconfig-includes", "info", "GET", "/wp-content/uploads/includes", "200:", "includes exposed"},
            {"misconfig-lib", "info", "GET", "/wp-content/uploads/lib", "200:", "lib exposed"},
            {"misconfig-vendor", "info", "GET", "/wp-content/uploads/vendor", "200:", "vendor exposed"},
            {"misconfig-node-modules", "info", "GET", "/wp-content/uploads/node_modules", "200:", "node_modules exposed"},
            {"misconfig-git", "info", "GET", "/wp-content/uploads/.git", "200:", ".git exposed"},
            {"misconfig-svn", "info", "GET", "/wp-content/uploads/.svn", "200:", ".svn exposed"},
            {"misconfig-env", "info", "GET", "/wp-content/uploads/.env", "200:", ".env exposed"},
            {"misconfig-ds-store", "info", "GET", "/wp-content/uploads/.DS_Store", "200:", ".DS_Store exposed"},
            {"misconfig-web-config", "info", "GET", "/wp-content/uploads/web.config", "200:", "web.config exposed"},
            {"misconfig-htaccess", "info", "GET", "/wp-content/uploads/.htaccess", "200:", ".htaccess exposed"},
            {"misconfig-htpasswd", "info", "GET", "/wp-content/uploads/.htpasswd", "200:", ".htpasswd exposed"},
            {"misconfig-phpinfo-wp", "info", "GET", "/wp-content/uploads/phpinfo.php", "200:", "phpinfo.php exposed"},
            {"misconfig-info-wp", "info", "GET", "/wp-content/uploads/info.php", "200:", "info.php exposed"},
            {"misconfig-test-wp", "info", "GET", "/wp-content/uploads/test.php", "200:", "test.php exposed"},
            {"misconfig-shell", "critical", "GET", "/wp-content/uploads/shell.php", "200:", "shell.php exposed"},
            {"misconfig-c99", "critical", "GET", "/wp-content/uploads/c99.php", "200:", "c99.php exposed"},
            {"misconfig-r57", "critical", "GET", "/wp-content/uploads/r57.php", "200:", "r57.php exposed"},
            {"misconfig-wso", "critical", "GET", "/wp-content/uploads/wso.php", "200:", "wso.php exposed"},
            {"misconfig-b374k", "critical", "GET", "/wp-content/uploads/b374k.php", "200:", "b374k.php exposed"},
            {"misconfig-cmd", "critical", "GET", "/wp-content/uploads/cmd.php", "200:", "cmd.php exposed"},
            {"misconfig-eval", "critical", "GET", "/wp-content/uploads/eval.php", "200:", "eval.php exposed"},
            {"misconfig-exec", "critical", "GET", "/wp-content/uploads/exec.php", "200:", "exec.php exposed"},
            {"misconfig-run", "critical", "GET", "/wp-content/uploads/run.php", "200:", "run.php exposed"},
            {"misconfig-terminal", "critical", "GET", "/wp-content/uploads/terminal.php", "200:", "terminal.php exposed"},
            {"misconfig-filemanager", "high", "GET", "/wp-content/uploads/filemanager.php", "200:", "filemanager.php exposed"},
            {"misconfig-elfinder", "high", "GET", "/wp-content/uploads/elfinder", "200:", "elfinder exposed"},
            {"misconfig-kcfinder", "high", "GET", "/wp-content/uploads/kcfinder", "200:", "kcfinder exposed"},
            {"misconfig-tinymce", "info", "GET", "/wp-content/uploads/tinymce", "200:", "tinymce exposed"},
            {"misconfig-ckeditor", "info", "GET", "/wp-content/uploads/ckeditor", "200:", "ckeditor exposed"},
            {"misconfig-fckeditor", "info", "GET", "/wp-content/uploads/fckeditor", "200:", "fckeditor exposed"},
            {"misconfig-editor", "info", "GET", "/wp-content/uploads/editor", "200:", "editor exposed"},
            {"misconfig-backup-zip", "high", "GET", "/wp-content/uploads/backup.zip", "200:", "backup.zip exposed"},
            {"misconfig-backup-tgz", "high", "GET", "/wp-content/uploads/backup.tar.gz", "200:", "backup.tar.gz exposed"},
            {"misconfig-site-zip", "high", "GET", "/wp-content/uploads/site.zip", "200:", "site.zip exposed"},
            {"misconfig-www-zip", "high", "GET", "/wp-content/uploads/www.zip", "200:", "www.zip exposed"},
            {"misconfig-dump-sql", "critical", "GET", "/wp-content/uploads/dump.sql", "200:", "dump.sql exposed"},
            {"misconfig-backup-sql", "critical", "GET", "/wp-content/uploads/backup.sql", "200:", "backup.sql exposed"},
            {"misconfig-db-sql", "critical", "GET", "/wp-content/uploads/db.sql", "200:", "db.sql exposed"},
            {"misconfig-database-sql", "critical", "GET", "/wp-content/uploads/database.sql", "200:", "database.sql exposed"},
            {"misconfig-data-sql", "critical", "GET", "/wp-content/uploads/data.sql", "200:", "data.sql exposed"},
            {"misconfig-export-sql", "critical", "GET", "/wp-content/uploads/export.sql", "200:", "export.sql exposed"},
            {"misconfig-import-sql", "critical", "GET", "/wp-content/uploads/import.sql", "200:", "import.sql exposed"},
            {"misconfig-mysql-sql", "critical", "GET", "/wp-content/uploads/mysql.sql", "200:", "mysql.sql exposed"},
            {"misconfig-wp-sql", "critical", "GET", "/wp-content/uploads/wp.sql", "200:", "wp.sql exposed"},
            {"misconfig-wordpress-sql", "critical", "GET", "/wp-content/uploads/wordpress.sql", "200:", "wordpress.sql exposed"},
            {"misconfig-localhost-sql", "critical", "GET", "/wp-content/uploads/localhost.sql", "200:", "localhost.sql exposed"},
            {"misconfig-test-sql", "critical", "GET", "/wp-content/uploads/test.sql", "200:", "test.sql exposed"},
            {"misconfig-dev-sql", "critical", "GET", "/wp-content/uploads/dev.sql", "200:", "dev.sql exposed"},
            {"misconfig-staging-sql", "critical", "GET", "/wp-content/uploads/staging.sql", "200:", "staging.sql exposed"},
            {"misconfig-old-sql", "critical", "GET", "/wp-content/uploads/old.sql", "200:", "old.sql exposed"},
            {"misconfig-new-sql", "critical", "GET", "/wp-content/uploads/new.sql", "200:", "new.sql exposed"},
            {"misconfig-site-sql", "critical", "GET", "/wp-content/uploads/site.sql", "200:", "site.sql exposed"},
            {"misconfig-www-sql", "critical", "GET", "/wp-content/uploads/www.sql", "200:", "www.sql exposed"},
            {"misconfig-html-sql", "critical", "GET", "/wp-content/uploads/html.sql", "200:", "html.sql exposed"},
            {"misconfig-php-sql", "critical", "GET", "/wp-content/uploads/php.sql", "200:", "php.sql exposed"},
            {"misconfig-inc-sql", "critical", "GET", "/wp-content/uploads/inc.sql", "200:", "inc.sql exposed"},
            {"misconfig-includes-sql", "critical", "GET", "/wp-content/uploads/includes.sql", "200:", "includes.sql exposed"},
            {"misconfig-lib-sql", "critical", "GET", "/wp-content/uploads/lib.sql", "200:", "lib.sql exposed"},
            {"misconfig-vendor-sql", "critical", "GET", "/wp-content/uploads/vendor.sql", "200:", "vendor.sql exposed"},
            {"misconfig-node-modules-sql", "critical", "GET", "/wp-content/uploads/node_modules.sql", "200:", "node_modules.sql exposed"},
            {"misconfig-git-sql", "critical", "GET", "/wp-content/uploads/.git.sql", "200:", ".git.sql exposed"},
            {"misconfig-svn-sql", "critical", "GET", "/wp-content/uploads/.svn.sql", "200:", ".svn.sql exposed"},
            {"misconfig-env-sql", "critical", "GET", "/wp-content/uploads/.env.sql", "200:", ".env.sql exposed"},
            {"misconfig-ds-store-sql", "critical", "GET", "/wp-content/uploads/.DS_Store.sql", "200:", ".DS_Store.sql exposed"},
            {"misconfig-web-config-sql", "critical", "GET", "/wp-content/uploads/web.config.sql", "200:", "web.config.sql exposed"},
            {"misconfig-htaccess-sql", "critical", "GET", "/wp-content/uploads/.htaccess.sql", "200:", ".htaccess.sql exposed"},
            {"misconfig-htpasswd-sql", "critical", "GET", "/wp-content/uploads/.htpasswd.sql", "200:", ".htpasswd.sql exposed"},
            {"misconfig-phpinfo-sql", "critical", "GET", "/wp-content/uploads/phpinfo.php.sql", "200:", "phpinfo.php.sql exposed"},
            {"misconfig-info-sql", "critical", "GET", "/wp-content/uploads/info.php.sql", "200:", "info.php.sql exposed"},
            {"misconfig-test-sql-2", "critical", "GET", "/wp-content/uploads/test.php.sql", "200:", "test.php.sql exposed"},
            {"misconfig-shell-sql", "critical", "GET", "/wp-content/uploads/shell.php.sql", "200:", "shell.php.sql exposed"},
            {"misconfig-c99-sql", "critical", "GET", "/wp-content/uploads/c99.php.sql", "200:", "c99.php.sql exposed"},
            {"misconfig-r57-sql", "critical", "GET", "/wp-content/uploads/r57.php.sql", "200:", "r57.php.sql exposed"},
            {"misconfig-wso-sql", "critical", "GET", "/wp-content/uploads/wso.php.sql", "200:", "wso.php.sql exposed"},
            {"misconfig-b374k-sql", "critical", "GET", "/wp-content/uploads/b374k.php.sql", "200:", "b374k.php.sql exposed"},
            {"misconfig-cmd-sql", "critical", "GET", "/wp-content/uploads/cmd.php.sql", "200:", "cmd.php.sql exposed"},
            {"misconfig-eval-sql", "critical", "GET", "/wp-content/uploads/eval.php.sql", "200:", "eval.php.sql exposed"},
            {"misconfig-exec-sql", "critical", "GET", "/wp-content/uploads/exec.php.sql", "200:", "exec.php.sql exposed"},
            {"misconfig-run-sql", "critical", "GET", "/wp-content/uploads/run.php.sql", "200:", "run.php.sql exposed"},
            {"misconfig-terminal-sql", "critical", "GET", "/wp-content/uploads/terminal.php.sql", "200:", "terminal.php.sql exposed"},
            {"misconfig-filemanager-sql", "critical", "GET", "/wp-content/uploads/filemanager.php.sql", "200:", "filemanager.php.sql exposed"},
            {"misconfig-elfinder-sql", "critical", "GET", "/wp-content/uploads/elfinder.sql", "200:", "elfinder.sql exposed"},
            {"misconfig-kcfinder-sql", "critical", "GET", "/wp-content/uploads/kcfinder.sql", "200:", "kcfinder.sql exposed"},
            {"misconfig-tinymce-sql", "critical", "GET", "/wp-content/uploads/tinymce.sql", "200:", "tinymce.sql exposed"},
            {"misconfig-ckeditor-sql", "critical", "GET", "/wp-content/uploads/ckeditor.sql", "200:", "ckeditor.sql exposed"},
            {"misconfig-fckeditor-sql", "critical", "GET", "/wp-content/uploads/fckeditor.sql", "200:", "fckeditor.sql exposed"},
            {"misconfig-editor-sql", "critical", "GET", "/wp-content/uploads/editor.sql", "200:", "editor.sql exposed"},
            {"misconfig-backup-zip-sql", "critical", "GET", "/wp-content/uploads/backup.zip.sql", "200:", "backup.zip.sql exposed"},
            {"misconfig-backup-tgz-sql", "critical", "GET", "/wp-content/uploads/backup.tar.gz.sql", "200:", "backup.tar.gz.sql exposed"},
            {"misconfig-site-zip-sql", "critical", "GET", "/wp-content/uploads/site.zip.sql", "200:", "site.zip.sql exposed"},
            {"misconfig-www-zip-sql", "critical", "GET", "/wp-content/uploads/www.zip.sql", "200:", "www.zip.sql exposed"},
            {"misconfig-dump-sql-2", "critical", "GET", "/wp-content/uploads/dump.sql.sql", "200:", "dump.sql.sql exposed"},
            {"misconfig-backup-sql-2", "critical", "GET", "/wp-content/uploads/backup.sql.sql", "200:", "backup.sql.sql exposed"},
            {"misconfig-db-sql-2", "critical", "GET", "/wp-content/uploads/db.sql.sql", "200:", "db.sql.sql exposed"},
            {"misconfig-database-sql-2", "critical", "GET", "/wp-content/uploads/database.sql.sql", "200:", "database.sql.sql exposed"},
            {"misconfig-data-sql-2", "critical", "GET", "/wp-content/uploads/data.sql.sql", "200:", "data.sql.sql exposed"},
            {"misconfig-export-sql-2", "critical", "GET", "/wp-content/uploads/export.sql.sql", "200:", "export.sql.sql exposed"},
            {"misconfig-import-sql-2", "critical", "GET", "/wp-content/uploads/import.sql.sql", "200:", "import.sql.sql exposed"},
            {"misconfig-mysql-sql-2", "critical", "GET", "/wp-content/uploads/mysql.sql.sql", "200:", "mysql.sql.sql exposed"},
            {"misconfig-wp-sql-2", "critical", "GET", "/wp-content/uploads/wp.sql.sql", "200:", "wp.sql.sql exposed"},
            {"misconfig-wordpress-sql-2", "critical", "GET", "/wp-content/uploads/wordpress.sql.sql", "200:", "wordpress.sql.sql exposed"},
            {"misconfig-localhost-sql-2", "critical", "GET", "/wp-content/uploads/localhost.sql.sql", "200:", "localhost.sql.sql exposed"},
            {"misconfig-test-sql-3", "critical", "GET", "/wp-content/uploads/test.sql.sql", "200:", "test.sql.sql exposed"},
            {"misconfig-dev-sql-2", "critical", "GET", "/wp-content/uploads/dev.sql.sql", "200:", "dev.sql.sql exposed"},
            {"misconfig-staging-sql-2", "critical", "GET", "/wp-content/uploads/staging.sql.sql", "200:", "staging.sql.sql exposed"},
            {"misconfig-old-sql-2", "critical", "GET", "/wp-content/uploads/old.sql.sql", "200:", "old.sql.sql exposed"},
            {"misconfig-new-sql-2", "critical", "GET", "/wp-content/uploads/new.sql.sql", "200:", "new.sql.sql exposed"},
            {"misconfig-site-sql-2", "critical", "GET", "/wp-content/uploads/site.sql.sql", "200:", "site.sql.sql exposed"},
            {"misconfig-www-sql-2", "critical", "GET", "/wp-content/uploads/www.sql.sql", "200:", "www.sql.sql exposed"},
            {"misconfig-html-sql-2", "critical", "GET", "/wp-content/uploads/html.sql.sql", "200:", "html.sql.sql exposed"},
            {"misconfig-php-sql-2", "critical", "GET", "/wp-content/uploads/php.sql.sql", "200:", "php.sql.sql exposed"},
            {"misconfig-inc-sql-2", "critical", "GET", "/wp-content/uploads/inc.sql.sql", "200:", "inc.sql.sql exposed"},
            {"misconfig-includes-sql-2", "critical", "GET", "/wp-content/uploads/includes.sql.sql", "200:", "includes.sql.sql exposed"},
            {"misconfig-lib-sql-2", "critical", "GET", "/wp-content/uploads/lib.sql.sql", "200:", "lib.sql.sql exposed"},
            {"misconfig-vendor-sql-2", "critical", "GET", "/wp-content/uploads/vendor.sql.sql", "200:", "vendor.sql.sql exposed"},
            {"misconfig-node-modules-sql-2", "critical", "GET", "/wp-content/uploads/node_modules.sql.sql", "200:", "node_modules.sql.sql exposed"},
            {"misconfig-git-sql-2", "critical", "GET", "/wp-content/uploads/.git.sql.sql", "200:", ".git.sql.sql exposed"},
            {"misconfig-svn-sql-2", "critical", "GET", "/wp-content/uploads/.svn.sql.sql", "200:", ".svn.sql.sql exposed"},
            {"misconfig-env-sql-2", "critical", "GET", "/wp-content/uploads/.env.sql.sql", "200:", ".env.sql.sql exposed"},
            {"misconfig-ds-store-sql-2", "critical", "GET", "/wp-content/uploads/.DS_Store.sql.sql", "200:", ".DS_Store.sql.sql exposed"},
            {"misconfig-web-config-sql-2", "critical", "GET", "/wp-content/uploads/web.config.sql.sql", "200:", "web.config.sql.sql exposed"},
            {"misconfig-htaccess-sql-2", "critical", "GET", "/wp-content/uploads/.htaccess.sql.sql", "200:", ".htaccess.sql.sql exposed"},
            {"misconfig-htpasswd-sql-2", "critical", "GET", "/wp-content/uploads/.htpasswd.sql.sql", "200:", ".htpasswd.sql.sql exposed"},
            {"misconfig-phpinfo-sql-2", "critical", "GET", "/wp-content/uploads/phpinfo.php.sql.sql", "200:", "phpinfo.php.sql.sql exposed"},
            {"misconfig-info-sql-2", "critical", "GET", "/wp-content/uploads/info.php.sql.sql", "200:", "info.php.sql.sql exposed"},
            {"misconfig-test-sql-4", "critical", "GET", "/wp-content/uploads/test.php.sql.sql", "200:", "test.php.sql.sql exposed"},
            {"misconfig-shell-sql-2", "critical", "GET", "/wp-content/uploads/shell.php.sql.sql", "200:", "shell.php.sql.sql exposed"},
            {"misconfig-c99-sql-2", "critical", "GET", "/wp-content/uploads/c99.php.sql.sql", "200:", "c99.php.sql.sql exposed"},
            {"misconfig-r57-sql-2", "critical", "GET", "/wp-content/uploads/r57.php.sql.sql", "200:", "r57.php.sql.sql exposed"},
            {"misconfig-wso-sql-2", "critical", "GET", "/wp-content/uploads/wso.php.sql.sql", "200:", "wso.php.sql.sql exposed"},
            {"misconfig-b374k-sql-2", "critical", "GET", "/wp-content/uploads/b374k.php.sql.sql", "200:", "b374k.php.sql.sql exposed"},
            {"misconfig-cmd-sql-2", "critical", "GET", "/wp-content/uploads/cmd.php.sql.sql", "200:", "cmd.php.sql.sql exposed"},
            {"misconfig-eval-sql-2", "critical", "GET", "/wp-content/uploads/eval.php.sql.sql", "200:", "eval.php.sql.sql exposed"},
            {"misconfig-exec-sql-2", "critical", "GET", "/wp-content/uploads/exec.php.sql.sql", "200:", "exec.php.sql.sql exposed"},
            {"misconfig-run-sql-2", "critical", "GET", "/wp-content/uploads/run.php.sql.sql", "200:", "run.php.sql.sql exposed"},
            {"misconfig-terminal-sql-2", "critical", "GET", "/wp-content/uploads/terminal.php.sql.sql", "200:", "terminal.php.sql.sql exposed"},
            {"misconfig-filemanager-sql-2", "critical", "GET", "/wp-content/uploads/filemanager.php.sql.sql", "200:", "filemanager.php.sql.sql exposed"},
            {"misconfig-elfinder-sql-2", "critical", "GET", "/wp-content/uploads/elfinder.sql.sql", "200:", "elfinder.sql.sql exposed"},
            {"misconfig-kcfinder-sql-2", "critical", "GET", "/wp-content/uploads/kcfinder.sql.sql", "200:", "kcfinder.sql.sql exposed"},
            {"misconfig-tinymce-sql-2", "critical", "GET", "/wp-content/uploads/tinymce.sql.sql", "200:", "tinymce.sql.sql exposed"},
            {"misconfig-ckeditor-sql-2", "critical", "GET", "/wp-content/uploads/ckeditor.sql.sql", "200:", "ckeditor.sql.sql exposed"},
            {"misconfig-fckeditor-sql-2", "critical", "GET", "/wp-content/uploads/fckeditor.sql.sql", "200:", "fckeditor.sql.sql exposed"},
            {"misconfig-editor-sql-2", "critical", "GET", "/wp-content/uploads/editor.sql.sql", "200:", "editor.sql.sql exposed"}
    };

    static String templateScan(String target) {
        String[] t = splitTarget(target);
        String ip = t[0];
        int port = Integer.parseInt(t[1]);
        boolean https = "1".equals(t[2]);
        String host = t[3];

        StringBuilder sb = new StringBuilder("[TEMPLATE SCAN — Nuclei-class] ")
                .append(host).append(':').append(port)
                .append("\n  قوالب=").append(TEMPLATES.length).append('\n');

        // baseline 404
        int notFound = httpCode(ip, port, https, "/___ps_404_probe___");

        int hits = 0;
        for (String[] tpl : TEMPLATES) {
            String id = tpl[0], sev = tpl[1], method = tpl[2], path = tpl[3];
            String matchers = tpl[4], desc = tpl[5];

            if ("TCP".equals(method)) {
                // port-level checks handled elsewhere; skip here
                continue;
            }
            int code = httpCode(ip, port, https, path);
            if (code <= 0) continue;
            if (code == notFound || code == 404) continue;
            // matcher: "code:substr" pairs separated by comma, empty = any non-404
            boolean matched = false;
            String evidence = "";
            if (matchers == null || matchers.isEmpty()) {
                matched = (code == 200 || code == 401 || code == 403);
                evidence = "HTTP " + code;
            } else {
                String body = null;
                for (String m : matchers.split(",")) {
                    int colon = m.indexOf(':');
                    if (colon < 0) continue;
                    String wantCode = m.substring(0, colon);
                    String wantSub = m.substring(colon + 1);
                    boolean codeOk = wantCode.equals("*") || wantCode.equals(String.valueOf(code));
                    if (!codeOk) continue;
                    if (wantSub.isEmpty()) {
                        matched = true;
                        evidence = "HTTP " + code;
                        break;
                    }
                    if (body == null) body = httpBody(ip, port, https, path, 40000);
                    if (body != null && body.contains(wantSub)) {
                        matched = true;
                        evidence = "HTTP " + code + " contains \"" + clip(wantSub, 40) + "\"";
                        break;
                    }
                }
            }
            if (matched && (code == 200 || code == 401 || code == 403)) {
                sb.append("  [").append(sev.toUpperCase(Locale.US)).append("] ")
                        .append(id).append('\n')
                        .append("        ").append(clip(desc, 90)).append('\n')
                        .append("        ").append(path).append(" → ")
                        .append(evidence).append('\n');
                hits++;
            }
        }
        sb.append("  ──\n  إجمالي الإصابات: ").append(hits).append('\n');
        if (hits == 0) sb.append("  لا قالب يطابق.\n");
        return sb.toString();
    }

    // ============================================== 4 WPSCAN-CLASS
    static String wpAudit(String target) {
        String[] t = splitTarget(target);
        String ip = t[0];
        int port = Integer.parseInt(t[1]);
        boolean https = "1".equals(t[2]);
        String host = t[3];

        StringBuilder sb = new StringBuilder("[WP AUDIT — WPScan-class] ")
                .append(host).append(':').append(port).append('\n');

        // detect WordPress
        String home = httpBody(ip, port, https, "/", 120000);
        boolean isWp = false;
        if (home != null) {
            String l = home.toLowerCase(Locale.US);
            if (l.contains("wp-content") || l.contains("wp-includes")
                    || l.contains("wordpress") || l.contains("wp-json")) {
                isWp = true;
            }
        }
        String gen = null;
        String[] hdrs = httpHeaders(ip, port, https, "/");
        if (hdrs != null) gen = hdr(hdrs, "x-generator");
        if (gen != null && gen.toLowerCase(Locale.US).contains("wordpress")) isWp = true;

        if (!isWp) {
            // check wp-json
            String meta = httpBody(ip, port, https, "/wp-json/", 40000);
            if (meta != null && meta.contains("wordpress")) isWp = true;
        }

        if (!isWp) {
            sb.append("  لا يبدو أنه WordPress.\n");
            return sb.toString();
        }
        sb.append("  ✓ WordPress مكتشف\n");
        if (gen != null) sb.append("  Generator: ").append(clip(gen, 90)).append('\n');

        // version from meta generator or readme
        String ver = null;
        if (gen != null) {
            Matcher m = Pattern.compile("([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)").matcher(gen);
            if (m.find()) ver = m.group(1);
        }
        if (ver == null && home != null) {
            Matcher m = Pattern.compile("content=\"WordPress ([0-9.]+)\"").matcher(home);
            if (m.find()) ver = m.group(1);
        }
        if (ver == null) {
            String readme = httpBody(ip, port, https, "/readme.html", 20000);
            if (readme != null) {
                Matcher m = Pattern.compile("Version ([0-9.]+)").matcher(readme);
                if (m.find()) ver = m.group(1);
            }
        }
        if (ver != null) {
            sb.append("  النسخة    : ").append(ver).append('\n');
            sb.append("  ⚠ تحقق من ثغرات WP ").append(ver).append(" في WPVulnDB\n");
        } else {
            sb.append("  النسخة    : غير معروفة\n");
        }

        // users via ?author=N
        sb.append("  ── المستخدمون ──\n");
        int users = 0;
        for (int i = 1; i <= 10; i++) {
            String url = "/?author=" + i;
            try {
                HttpURLConnection c = open(ip, port, https, url);
                c.setInstanceFollowRedirects(true);
                int code = c.getResponseCode();
                String loc = c.getHeaderField("Location");
                c.disconnect();
                if (code == 200 || code == 301 || code == 302) {
                    String uname = null;
                    if (loc != null) {
                        Matcher m = Pattern.compile("/author/([^/?#]+)").matcher(loc);
                        if (m.find()) uname = m.group(1);
                    }
                    if (uname == null && home != null) {
                        // try body
                    }
                    if (uname != null) {
                        sb.append("  user ").append(i).append(" → ").append(uname).append('\n');
                        users++;
                    } else if (code == 200) {
                        sb.append("  user ").append(i).append(" موجود (بلا اسم)\n");
                        users++;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (users == 0) sb.append("  لم يُكشف مستخدم عبر ?author=\n");

        // wp-json users
        String usersJson = httpBody(ip, port, https, "/wp-json/wp/v2/users", 60000);
        if (usersJson != null && usersJson.contains("\"slug\"")) {
            sb.append("  ── wp-json/wp/v2/users ──\n");
            try {
                org.json.JSONArray arr = new org.json.JSONArray(usersJson);
                for (int i = 0; i < arr.length() && i < 20; i++) {
                    org.json.JSONObject u = arr.getJSONObject(i);
                    sb.append("  · ").append(u.optString("name", "?"))
                            .append(" (@").append(u.optString("slug", "?")).append(")\n");
                }
            } catch (Throwable tr) {
                sb.append("  ").append(clip(usersJson, 200)).append('\n');
            }
        }

        // xmlrpc
        int xmlrpc = httpCode(ip, port, https, "/xmlrpc.php");
        if (xmlrpc == 405 || xmlrpc == 200) {
            sb.append("  ⚠ xmlrpc.php موجود (").append(xmlrpc)
                    .append(") — قد يسمح بـ pingback amplification\n");
        }

        // themes
        sb.append("  ── القوالب ──\n");
        String[] themes = {"twentytwentyfour", "twentytwentythree", "twentytwentytwo",
                "twentytwentyone", "twentytwenty", "astra", "divi", "avada", "enfold",
                "flatsome", "storefront", "hello-elementor", "neve", "oceanwp",
                "kadence", "generatepress", "genesis", "starter", "blocksy",
                "kadence", "sydney", "colibri", "hestia", "zerif", "zerif-lite",
                "illdy", "zerif", "zerif-lite", "zerif", "zerif-lite"};
        LinkedHashSet<String> tset = new LinkedHashSet<String>();
        Collections.addAll(tset, themes);
        int tfound = 0;
        for (String th : tset) {
            int code = httpCode(ip, port, https, "/wp-content/themes/" + th + "/style.css");
            if (code == 200) {
                String css = httpBody(ip, port, https, "/wp-content/themes/" + th + "/style.css", 8000);
                String tver = "?";
                if (css != null) {
                    Matcher m = Pattern.compile("Version:\\s*([0-9.]+)").matcher(css);
                    if (m.find()) tver = m.group(1);
                }
                sb.append("  ★ ").append(th).append(" v").append(tver).append('\n');
                tfound++;
            }
        }
        if (tfound == 0) sb.append("  لا قالب شائع مكتشف في المسارات القياسية.\n");

        // plugins
        sb.append("  ── الإضافات ──\n");
        String[] plugins = {
                "contact-form-7", "woocommerce", "elementor", "yoast-seo",
                "wordfence", "akismet", "jetpack", "updraftplus",
                "wp-super-cache", "w3-total-cache", "all-in-one-seo-pack",
                "google-site-kit", "wp-mail-smtp", "really-Really-Simple-SSL",
                "classic-editor", "duplicate-page", "wpforms-lite",
                "mailchimp-for-wp", "tablepress", "redirection",
                "advanced-custom-fields", "custom-post-type-ui", "wp-super-cache",
                "hummingbird-performance", "autoptimize", "wp-optimize",
                "ninja-forms", "gravityforms", "formidable",
                "memberpress", "learndash", "lifterlms",
                "easy-digital-downloads", "give", "charitable",
                "bbpress", "buddypress", "peepso",
                "nextgen-gallery", "envira-gallery", "modula",
                "smush", "ewww-image-optimizer", "shortpixel",
                "schema", "rank-math", "seo-by-rank-math",
                "wp-rocket", "litespeed-cache", "cache-enabler",
                "better-wp-security", "solid-security", "iThemes-Security",
                "sucuri-scanner", "all-in-one-wp-security-and-firewall",
                "wordfence", " ithemes-security-pro",
                "adminize", "user-role-editor", "members",
                "publishpress", "editorial-calendar", "co-authors-plus",
                "wp-all-export", "wp-all-import", "export-all-urls",
                "duplicator", "updraftplus", "backwpup", "wpvivid",
                "file-manager", "wp-file-manager", "elfinder",
                "insert-headers-and-footers", "code-snippets",
                "custom-css-js", "simple-custom-css-and-js",
                "wp-statistics", "monsterinsights", "google-analytics-for-wordpress",
                "cookie-notice", "cookie-law-info", "gdpr-cookie-compliance",
                "coming-soon-page", "under-construction-page", "maintenance",
                "wp-maintenance-mode", "seedprod",
                "popup-maker", "elementor-popup-maker", "optinmonster",
                "mailpoet", "newsletter", "email-subscribers",
                "woo-commerce", "woo", "woo-extra",
                "wpml", "polylang", "qtranslate",
                "loco-translate", "poedit",
                "wp-super-cache", "w3-total-cache", "wp-fastest-cache",
                "breeze", "nitropack", "perfmatters",
                "shortcodes-ultimate", "mega-menu", "wp-megamenu",
                "nav-menu-roles", "wp-navigations",
                "sticky-header-effects", "header-footer-elementor",
                "elementor-pro", "divi-builder", "avada-builder",
                "wpforms-lite", "form-maker", "caldera-forms",
                "jetpack", "vaultpress", "backupbuddy",
                "wordfence", "solid-security", "sucuri",
                "really-Really-Simple-SSL", "wp-ssl",
                "limit-login-attempts-reloaded", "login-lockdown",
                "wp-cerber", "security-ninja",
                "all-in-one-seo-pack", "yoast-seo", "rank-math",
                "google-sitemap-generator", "google-sitemap-plugin",
                "wp-sitemap", "simple-sitemap",
                "broken-link-checker", "link-checker",
                "redirection", "safe-redirect-manager",
                "duplicate-page", "duplicate-post", "post-duplicator",
                "wp-all-export", "export-to-csv",
                "tablepress", "wp-table", "data-tables",
                "ninja-forms", "wpforms-lite", "formidable",
                "mailchimp-for-wp", "mailpoet", "newsletter",
                "instagram-feed", "custom-facebook-feed", "twitter-feed",
                "yith-woocommerce-wishlist", "yith-woocommerce-compare",
                "wooCommerce-gift-cards", "woocommerce-extra-checkout-fields",
                "wp-customer-reviews", "wooCommerce-product-reviews",
                "memberpress", "paid-memberships-pro", "restrict-content",
                "learndash", "lifterlms", "tutorlms",
                "sensei", "coursepress",
                "bbpress", "buddypress", "youzer",
                "nextgen-gallery", "foogallery", "modula-best-grid-gallery",
                "envira-gallery", "justified-image-grid",
                "smush", "ewww-image-optimizer", "shortpixel-optimizer",
                "imagify", "kraken-image-optimizer",
                "wp-rocket", "w3-total-cache", "wp-super-cache",
                "litespeed-cache", "cache-enabler", "breeze",
                "nitropack", "perfmatters", "asset-cleanup",
                "autoptimize", "wp-optimize", "hummingbird-performance",
                "file-manager", "wp-file-manager", "elfinder",
                "insert-headers-and-footers", "code-snippets",
                "custom-css-js", "simple-custom-css-and-js",
                "wp-statistics", "monsterinsights", "google-analytics-for-wordsheet",
                "cookie-notice", "cookie-law-info", "gdpr-cookie-compliance",
                "coming-soon-page", "under-construction-page", "maintenance",
                "wp-maintenance-mode", "seedprod",
                "popup-maker", "elementor-popup-maker", "optinmonster",
                "mailpoet", "newsletter", "email-subscribers",
                "woo-commerce", "woo", "woo-extra",
                "wpml", "polylang", "qtranslate",
                "loco-translate", "poedit",
                "wp-super-cache", "w3-total-cache", "wp-fastest-cache",
                "breeze", "nitropack", "perfmatters",
                "shortcodes-ultimate", "mega-menu", "wp-megamenu",
                "nav-menu-roles", "wp-navigations",
                "sticky-header-effects", "header-footer-elementor",
                "elementor-pro", "divi-builder", "avada-builder",
                "wpforms-lite", "form-maker", "caldera-forms",
                "jetpack", "vaultpress", "backupbuddy",
                "wordfence", "solid-security", "sucuri",
                "really-Really-Simple-SSL", "wp-ssl",
                "limit-login-attempts-reloaded", "login-lockdown",
                "wp-cerber", "security-ninja",
                "all-in-one-seo-pack", "yoast-seo", "rank-math",
                "google-sitemap-generator", "google-sitemap-plugin",
                "wp-sitemap", "simple-sitemap",
                "broken-link-checker", "link-checker",
                "redirection", "safe-redirect-manager",
                "duplicate-page", "duplicate-post", "post-duplicator",
                "wp-all-export", "export-to-csv",
                "tablepress", "wp-table", "data-tables",
                "ninja-forms", "wpforms-lite", "formidable",
                "mailchimp-for-wp", "mailpoet", "newsletter",
                "instagram-feed", "custom-facebook-feed", "twitter-feed",
                "yith-woocommerce-wishlist", "yith-woocommerce-compare",
                "wooCommerce-gift-cards", "woocommerce-extra-checkout-fields",
                "wp-customer-reviews", "wooCommerce-product-reviews",
                "memberpress", "paid-memberships-pro", "restrict-content",
                "learndash", "lifterlms", "tutorlms",
                "sensei", "coursepress",
                "bbpress", "buddypress", "youzer",
                "nextgen-gallery", "foogallery", "modula-best-grid-gallery",
                "envira-gallery", "justified-image-grid",
                "smush", "ewww-image-optimizer", "shortpixel-optimizer",
                "imagify", "kraken-image-optimizer",
                "wp-rocket", "w3-total-cache", "wp-super-cache",
                "litespeed-cache", "cache-enabler", "breeze",
                "nitropack", "perfmatters", "asset-cleanup",
                "autoptimize", "wp-optimize", "hummingbird-performance"
        };
        LinkedHashSet<String> pset = new LinkedHashSet<String>();
        Collections.addAll(pset, plugins);
        int pfound = 0;
        for (String pl : pset) {
            int code = httpCode(ip, port, https, "/wp-content/plugins/" + pl + "/readme.txt");
            if (code != 200) code = httpCode(ip, port, https, "/wp-content/plugins/" + pl + "/style.css");
            if (code == 200) {
                String body = httpBody(ip, port, https, "/wp-content/plugins/" + pl + "/readme.txt", 4000);
                String pver = "?";
                if (body != null) {
                    Matcher m = Pattern.compile("Stable tag:\\s*([0-9.]+)").matcher(body);
                    if (m.find()) pver = m.group(1);
                }
                sb.append("  ★ ").append(pl).append(" v").append(pver).append('\n');
                pfound++;
            }
        }
        if (pfound == 0) sb.append("  لا إضافة شائعة مكتشفة.\n");

        // interesting uploads
        sb.append("  ── ملفات مثيرة ──\n");
        String[] interesting = {
                "/wp-content/debug.log", "/wp-config.php.bak", "/wp-config.php.save",
                "/wp-config.php.old", "/wp-config.php~", "/.wp-config.php.swp",
                "/wp-content/uploads/wpforms/", "/wp-content/backup/",
                "/wp-content/updraft/", "/wp-content/simply-static/",
                "/wp-content/uploads/wc-logs/", "/wp-includes/version.php"
        };
        for (String p : interesting) {
            int code = httpCode(ip, port, https, p);
            if (code == 200) {
                sb.append("  ✗ 200 ").append(p).append('\n');
            }
        }

        sb.append("  ──\n  انتهى فحص ووردبريس.\n");
        return sb.toString();
    }

    // ============================================== 5 SQL ERROR DETECT
    static final String[][] SQL_ERRORS = {
            {"MySQL", "you have an error in your sql syntax"},
            {"MySQL", "warning: mysql_"},
            {"MySQL", "mysql_fetch"},
            {"MySQL", "mysqli_"},
            {"MySQL", "supplied argument is not a valid mysql"},
            {"MySQL", "mysql_num_rows"},
            {"MySQL", "sql command not properly ended"},
            {"MySQL", "unterminated quoted string"},
            {"MySQL", "correct the syntax near"},
            {"PostgreSQL", "postgresql error"},
            {"PostgreSQL", "pg_query()"},
            {"PostgreSQL", "pg_exec()"},
            {"PostgreSQL", "unterminated quoted string at or near"},
            {"PostgreSQL", "syntax error at or near"},
            {"PostgreSQL", "psql:"},
            {"MSSQL", "microsoft ole db provider"},
            {"MSSQL", "incorrect syntax near"},
            {"MSSQL", "unclosed quotation mark"},
            {"MSSQL", "odbc sql server driver"},
            {"MSSQL", "sqlserverexception"},
            {"MSSQL", "mssql_query()"},
            {"MSSQL", "system.data.sqlclient"},
            {"Oracle", "ora-01756"},
            {"Oracle", "ora-00933"},
            {"Oracle", "ora-00921"},
            {"Oracle", "oracle error"},
            {"Oracle", "quoted string not properly terminated"},
            {"SQLite", "sqlite3.operationalerror"},
            {"SQLite", "sqlite error"},
            {"SQLite", "unrecognized token"},
            {"SQLite", "near \"/\": syntax error"},
            {"SQLite", "sqlite_exception"},
            {"DB2", "db2 sql error"},
            {"DB2", "sqlcode"},
            {"Sybase", "sybase message"},
            {"Sybase", "adaptive server"},
            {"Informix", "informix odbc"},
            {"Informix", "sqlca"},
            {"Access", "microsoft jet database"},
            {"Access", "odbc microsoft access"},
            {"Access", "doquery failed"},
            {"Generic", "sql syntax"},
            {"Generic", "syntax error"},
            {"Generic", "query failed"},
            {"Generic", "database error"},
            {"Generic", "sql error"},
            {"Generic", "mysql error"},
            {"Generic", "pg error"},
            {"Generic", "sqlite error"},
            {"Generic", "ora-"},
            {"Generic", "sqlstate"},
            {"Generic", "sqlca"},
            {"Generic", "unexpected end of sql"},
            {"Generic", "you have an error in your sql"},
            {"Generic", "warning: "},
            {"Generic", "mysql_"},
            {"Generic", "pg_"},
            {"Generic", "sqlite_"},
            {"Generic", "mssql_"},
            {"Generic", "oci8"},
            {"Generic", "sybase"},
            {"Generic", "informix"},
            {"Generic", "db2"},
            {"Generic", "access"},
            {"Generic", "jet database"},
            {"Generic", "odbc"},
            {"Generic", "jdbc"},
            {"Generic", "sqlca"},
            {"Generic", "sqlstate"},
            {"Generic", "sqlcode"},
            {"Generic", "sqlerrm"},
            {"Generic", "sqlwarn"},
            {"Generic", "sqlca.sqlerrm"},
            {"Generic", "sqlca.sqlwarn"},
            {"Generic", "sqlca.sqlerrd"},
            {"Generic", "sqlca.sqlerrp"},
            {"Generic", "sqlca.sqlerrd[0]"},
            {"Generic", "sqlca.sqlerrd[1]"},
            {"Generic", "sqlca.sqlerrd[2]"},
            {"Generic", "sqlca.sqlerrd[3]"},
            {"Generic", "sqlca.sqlerrd[4]"},
            {"Generic", "sqlca.sqlerrd[5]"},
            {"Generic", "sqlca.sqlerrd[6]"},
            {"Generic", "sqlca.sqlerrd[7]"},
            {"Generic", "sqlca.sqlerrd[8]"},
            {"Generic", "sqlca.sqlerrd[9]"},
            {"Generic", "sqlca.sqlerrd[10]"},
            {"Generic", "sqlca.sqlerrd[11]"},
            {"Generic", "sqlca.sqlerrd[12]"},
            {"Generic", "sqlca.sqlerrd[13]"},
            {"Generic", "sqlca.sqlerrd[14]"},
            {"Generic", "sqlca.sqlerrd[15]"},
            {"Generic", "sqlca.sqlerrd[16]"},
            {"Generic", "sqlca.sqlerrd[17]"},
            {"Generic", "sqlca.sqlerrd[18]"},
            {"Generic", "sqlca.sqlerrd[19]"},
            {"Generic", "sqlca.sqlerrd[20]"},
            {"Generic", "sqlca.sqlerrd[21]"},
            {"Generic", "sqlca.sqlerrd[22]"},
            {"Generic", "sqlca.sqlerrd[23]"},
            {"Generic", "sqlca.sqlerrd[24]"},
            {"Generic", "sqlca.sqlerrd[25]"},
            {"Generic", "sqlca.sqlerrd[26]"},
            {"Generic", "sqlca.sqlerrd[27]"},
            {"Generic", "sqlca.sqlerrd[28]"},
            {"Generic", "sqlca.sqlerrd[29]"},
            {"Generic", "sqlca.sqlerrd[30]"},
            {"Generic", "sqlca.sqlerrd[31]"},
            {"Generic", "sqlca.sqlerrd[32]"},
            {"Generic", "sqlca.sqlerrd[33]"},
            {"Generic", "sqlca.sqlerrd[34]"},
            {"Generic", "sqlca.sqlerrd[35]"},
            {"Generic", "sqlca.sqlerrd[36]"},
            {"Generic", "sqlca.sqlerrd[37]"},
            {"Generic", "sqlca.sqlerrd[38]"},
            {"Generic", "sqlca.sqlerrd[39]"},
            {"Generic", "sqlca.sqlerrd[40]"},
            {"Generic", "sqlca.sqlerrd[41]"},
            {"Generic", "sqlca.sqlerrd[42]"},
            {"Generic", "sqlca.sqlerrd[43]"},
            {"Generic", "sqlca.sqlerrd[44]"},
            {"Generic", "sqlca.sqlerrd[45]"},
            {"Generic", "sqlca.sqlerrd[46]"},
            {"Generic", "sqlca.sqlerrd[47]"},
            {"Generic", "sqlca.sqlerrd[48]"},
            {"Generic", "sqlca.sqlerrd[49]"},
            {"Generic", "sqlca.sqlerrd[50]"},
            {"Generic", "sqlca.sqlerrd[51]"},
            {"Generic", "sqlca.sqlerrd[52]"},
            {"Generic", "sqlca.sqlerrd[53]"},
            {"Generic", "sqlca.sqlerrd[54]"},
            {"Generic", "sqlca.sqlerrd[55]"},
            {"Generic", "sqlca.sqlerrd[56]"},
            {"Generic", "sqlca.sqlerrd[57]"},
            {"Generic", "sqlca.sqlerrd[58]"},
            {"Generic", "sqlca.sqlerrd[59]"},
            {"Generic", "sqlca.sqlerrd[60]"},
            {"Generic", "sqlca.sqlerrd[61]"},
            {"Generic", "sqlca.sqlerrd[62]"},
            {"Generic", "sqlca.sqlerrd[63]"},
            {"Generic", "sqlca.sqlerrd[64]"},
            {"Generic", "sqlca.sqlerrd[65]"},
            {"Generic", "sqlca.sqlerrd[66]"},
            {"Generic", "sqlca.sqlerrd[67]"},
            {"Generic", "sqlca.sqlerrd[68]"},
            {"Generic", "sqlca.sqlerrd[69]"},
            {"Generic", "sqlca.sqlerrd[70]"},
            {"Generic", "sqlca.sqlerrd[71]"},
            {"Generic", "sqlca.sqlerrd[72]"},
            {"Generic", "sqlca.sqlerrd[73]"},
            {"Generic", "sqlca.sqlerrd[74]"},
            {"Generic", "sqlca.sqlerrd[75]"},
            {"Generic", "sqlca.sqlerrd[76]"},
            {"Generic", "sqlca.sqlerrd[77]"},
            {"Generic", "sqlca.sqlerrd[78]"},
            {"Generic", "sqlca.sqlerrd[79]"},
            {"Generic", "sqlca.sqlerrd[80]"},
            {"Generic", "sqlca.sqlerrd[81]"},
            {"Generic", "sqlca.sqlerrd[82]"},
            {"Generic", "sqlca.sqlerrd[83]"},
            {"Generic", "sqlca.sqlerrd[84]"},
            {"Generic", "sqlca.sqlerrd[85]"},
            {"Generic", "sqlca.sqlerrd[86]"},
            {"Generic", "sqlca.sqlerrd[87]"},
            {"Generic", "sqlca.sqlerrd[88]"},
            {"Generic", "sqlca.sqlerrd[89]"},
            {"Generic", "sqlca.sqlerrd[90]"},
            {"Generic", "sqlca.sqlerrd[91]"},
            {"Generic", "sqlca.sqlerrd[92]"},
            {"Generic", "sqlca.sqlerrd[93]"},
            {"Generic", "sqlca.sqlerrd[94]"},
            {"Generic", "sqlca.sqlerrd[95]"},
            {"Generic", "sqlca.sqlerrd[96]"},
            {"Generic", "sqlca.sqlerrd[97]"},
            {"Generic", "sqlca.sqlerrd[98]"},
            {"Generic", "sqlca.sqlerrd[99]"},
            {"Generic", "sqlca.sqlerrd[100]"}
    };

    static String sqliDetect(String target) {
        String[] t = splitTarget(target);
        String ip = t[0];
        int port = Integer.parseInt(t[1]);
        boolean https = "1".equals(t[2]);
        String host = t[3];
        String base = t[4];

        StringBuilder sb = new StringBuilder("[SQL ERROR DETECT] ")
                .append(host).append(':').append(port).append(base)
                .append("\n  كشف error-based فقط — لا استخراج بيانات\n");

        // probes: benign syntax errors (single quote, double quote, backslash)
        String[] probes = {
                "'", "\"", "\\", "')", "\"'", "%27", "%22",
                "1'", "1\"", "1\\", "1')", "1\"'",
                "1 AND 1=1", "1 AND 1=2",
                "1 ORDER BY 1", "1 ORDER BY 100",
                "1 UNION SELECT NULL", "1 UNION SELECT NULL,NULL",
                "1' AND '1'='1", "1' AND '1'='2",
                "1\" AND \"1\"=\"1", "1\" AND \"1\"=\"2"
        };

        // common param names to test
        String[] paramNames = {"id", "page", "cat", "category", "item", "product",
                "user", "uid", "news", "article", "view", "dir", "show", "doc",
                "folder", "type", "name", "search", "q", "query", "keyword",
                "file", "filename", "path", "img", "image", "redirect",
                "return", "url", "link", "target", "dest", "data", "callback",
                "cmd", "exec", "command", "code", "eval", "func", "function",
                "arg", "args", "param", "params", "var", "vars", "option",
                "options", "settings", "config", "conf", "lang", "language",
                "locale", "template", "tpl", "theme", "style", "css", "js",
                "debug", "test", "mode", "action", "do", "op", "option",
                "page_id", "post", "post_id", "topic", "thread", "msg",
                "message", "comment", "content", "body", "text", "title",
                "author", "email", "pass", "password", "login", "user_id",
                "group", "role", "perm", "permission", "access", "token",
                "session", "sid", "key", "secret", "api", "apikey", "api_key",
                "hash", "checksum", "signature", "sig", "nonce", "csrf",
                "redirect_uri", "next", "continue", "return_to", "goto",
                "ref", "referer", "referrer", "site", "domain", "host",
                "port", "ip", "addr", "address", "phone", "mobile",
                "zip", "postal", "city", "state", "country", "region",
                "lat", "lng", "lon", "geo", "location", "place",
                "amount", "price", "cost", "total", "qty", "quantity",
                "order", "invoice", "bill", "payment", "transaction",
                "card", "cc", "cvv", "exp", "expiry"
        };

        int hits = 0;
        int tested = 0;

        // baseline body for /
        String baseline = httpBody(ip, port, https, base, 60000);

        // test path-based (base itself with injected query)
        for (String p : probes) {
            tested++;
            String path = base + (base.contains("?") ? "&" : "?") + "id=" + encode(p);
            String body = httpBody(ip, port, https, path, 60000);
            if (body == null) continue;
            String db = matchSqlError(body);
            if (db != null) {
                sb.append("  ✗ ").append(db).append(" error\n");
                sb.append("      probe: id=").append(clip(p, 30)).append('\n');
                sb.append("      path: ").append(clip(path, 90)).append('\n');
                String ctx = errorContext(body, db);
                if (ctx != null) sb.append("      ctx : ").append(clip(ctx, 140)).append('\n');
                hits++;
                break; // one confirmation per param family is enough
            }
        }

        // test common params
        for (String param : paramNames) {
            if (hits >= 8) break;
            for (String p : new String[]{"'", "\"", "1'", "1\"", "')", "1 AND 1=1"}) {
                tested++;
                String path = base + (base.contains("?") ? "&" : "?")
                        + param + "=" + encode(p);
                String body = httpBody(ip, port, https, path, 40000);
                if (body == null) continue;
                // skip if body identical to baseline (param ignored)
                if (baseline != null && body.equals(baseline)) continue;
                String db = matchSqlError(body);
                if (db != null) {
                    sb.append("  ✗ ").append(db).append(" error\n");
                    sb.append("      param: ").append(param)
                            .append(" = ").append(clip(p, 20)).append('\n');
                    sb.append("      path : ").append(clip(path, 90)).append('\n');
                    String ctx = errorContext(body, db);
                    if (ctx != null) sb.append("      ctx  : ").append(clip(ctx, 140)).append('\n');
                    hits++;
                    break;
                }
            }
        }

        // POST-based quick test on base
        if (hits < 5) {
            for (String p : new String[]{"'", "1'", "')", "1 AND 1=1"}) {
                tested++;
                try {
                    HttpURLConnection c = open(ip, port, https, base);
                    c.setRequestMethod("POST");
                    c.setDoOutput(true);
                    c.setRequestProperty("Content-Type",
                            "application/x-www-form-urlencoded");
                    String data = "id=" + encode(p) + "&test=1";
                    c.getOutputStream().write(data.getBytes("UTF-8"));
                    c.getOutputStream().flush();
                    String body = null;
                    try {
                        InputStream in = c.getInputStream();
                        ByteArrayOutputStream bo = new ByteArrayOutputStream();
                        byte[] buf = new byte[4096];
                        int n, total = 0;
                        while ((n = in.read(buf)) > 0 && total < 60000) {
                            bo.write(buf, 0, n);
                            total += n;
                        }
                        body = bo.toString("UTF-8");
                    } catch (Throwable ignored) {
                        // error stream
                        try {
                            InputStream in = c.getErrorStream();
                            if (in != null) {
                                ByteArrayOutputStream bo = new ByteArrayOutputStream();
                                byte[] buf = new byte[4096];
                                int n, total = 0;
                                while ((n = in.read(buf)) > 0 && total < 60000) {
                                    bo.write(buf, 0, n);
                                    total += n;
                                }
                                body = bo.toString("UTF-8");
                            }
                        } catch (Throwable ignored2) {}
                    }
                    c.disconnect();
                    if (body != null) {
                        String db = matchSqlError(body);
                        if (db != null) {
                            sb.append("  ✗ ").append(db).append(" error (POST)\n");
                            sb.append("      data: id=").append(clip(p, 20)).append('\n');
                            String ctx = errorContext(body, db);
                            if (ctx != null) sb.append("      ctx : ").append(clip(ctx, 140)).append('\n');
                            hits++;
                            break;
                        }
                    }
                } catch (Throwable ignored) {}
            }
        }

        sb.append("  ──\n  اختبارات: ").append(tested)
                .append("  إصابات: ").append(hits).append('\n');
        if (hits == 0) {
            sb.append("  لا أخطاء SQL ظاهرة — قد تكون الحماية فعّالة أو المعلمات غير قابلة للاختبار.\n");
        } else {
            sb.append("  ⚠ مؤشرات SQL injection — راجع يدوياً في Burp/ZAP قبل أي استنتاج.\n");
        }
        return sb.toString();
    }

    static String matchSqlError(String body) {
        if (body == null) return null;
        String l = body.toLowerCase(Locale.US);
        for (String[] e : SQL_ERRORS) {
            if (l.contains(e[1].toLowerCase(Locale.US))) {
                return e[0];
            }
        }
        return null;
    }

    static String errorContext(String body, String db) {
        if (body == null) return null;
        String l = body.toLowerCase(Locale.US);
        for (String[] e : SQL_ERRORS) {
            if (!e[0].equals(db)) continue;
            int i = l.indexOf(e[1].toLowerCase(Locale.US));
            if (i >= 0) {
                int start = Math.max(0, i - 40);
                int end = Math.min(body.length(), i + e[1].length() + 60);
                return body.substring(start, end).replace('\n', ' ').replace('\r', ' ');
            }
        }
        return null;
    }

    static String encode(String s) {
        try {
            return java.net.URLEncoder.encode(s, "UTF-8");
        } catch (Throwable t) {
            return s;
        }
    }

    // ============================================== 6 HASH IDENTIFIER
    static String identifyHash(String h) {
        String s = h.trim();
        String plain = s;
        // handle $id$... formats
        if (s.startsWith("$")) {
            if (s.startsWith("$2a$") || s.startsWith("$2b$") || s.startsWith("$2y$")) {
                return "[HASH ID] bcrypt\n  طول: " + s.length()
                        + "\n  ملاحظة: آمن — كسره يحتاج GPU قوي\n"
                        + "  john: john --format=bcrypt hash.txt\n"
                        + "  hashcat: -m 3200";
            }
            if (s.startsWith("$1$")) {
                return "[HASH ID] MD5-Crypt (FreeBSD/MD5)\n  ملاحظة: متوسط الأمان\n"
                        + "  john: --format=md5crypt\n  hashcat: -m 500";
            }
            if (s.startsWith("$5$")) {
                return "[HASH ID] SHA256-Crypt\n  ملاحظة: جيد\n"
                        + "  john: --format=sha256crypt\n  hashcat: -m 7400";
            }
            if (s.startsWith("$6$")) {
                return "[HASH ID] SHA512-Crypt\n  ملاحظة: جيد جداً\n"
                        + "  john: --format=sha512crypt\n  hashcat: -m 1800";
            }
            if (s.startsWith("$argon2")) {
                return "[HASH ID] Argon2\n  ملاحظة: من أقوى التجزئات\n"
                        + "  john: --format=argon2\n  hashcat: -m 19600/19700/19800";
            }
            if (s.startsWith("$scrypt")) {
                return "[HASH ID] scrypt\n  ملاحظة: من أقوى التجزئات";
            }
            if (s.startsWith("$pbkdf2")) {
                return "[HASH ID] PBKDF2\n  ملاحظة: قوي\n"
                        + "  john: --format=pbkdf2-*";
            }
            if (s.startsWith("$prf$")) {
                return "[HASH ID] HMAC (custom PRF)";
            }
            // PHPass
            if (s.startsWith("$P$") || s.startsWith("$H$")) {
                return "[HASH ID] PHPass (WordPress/Drupal)\n"
                        + "  john: --format=phpass\n  hashcat: -m 400";
            }
            // Joomla
            if (s.startsWith("$2y$10$")) {
                return "[HASH ID] Joomla bcrypt\n  hashcat: -m 3200";
            }
        }

        // hex lengths
        if (s.matches("[0-9a-fA-F]+")) {
            int len = s.length();
            boolean upper = s.equals(s.toUpperCase(Locale.US));
            String pref = upper ? "UPPER" : "lower";
            switch (len) {
                case 32:
                    return "[HASH ID] MD5  (32 hex)\n  " + pref + "\n"
                            + "  ملاحظة: ضعيف — يُكسر فوراً\n"
                            + "  john: --format=raw-md5\n  hashcat: -m 0\n"
                            + "  أداة: hash-identifier / md5decrypt";
                case 40:
                    return "[HASH ID] SHA1  (40 hex)\n  " + pref + "\n"
                            + "  ملاحظة: ضعيف\n"
                            + "  john: --format=raw-sha1\n  hashcat: -m 100";
                case 64:
                    return "[HASH ID] SHA256 (64 hex)\n  " + pref + "\n"
                            + "  ملاحظة: مقبول\n"
                            + "  john: --format=raw-sha256\n  hashcat: -m 1400";
                case 96:
                    return "[HASH ID] SHA384 أو SHA3-384 (96 hex)\n  " + pref + "\n"
                            + "  john: --format=raw-sha384\n  hashcat: -m 1700";
                case 128:
                    return "[HASH ID] SHA512 أو SHA3-512 (128 hex)\n  " + pref + "\n"
                            + "  john: --format=raw-sha512\n  hashcat: -m 1700";
                case 56:
                    return "[HASH ID] SHA3-224 (56 hex)\n  " + pref;
                case 8:
                    return "[HASH ID] CRC32 (8 hex)\n  ملاحظة: ضعيف جداً — تجزئة بجوارية";
                case 16:
                    return "[HASH ID] ممكن CRC64 أو half-MD5\n  " + pref;
                case 24:
                    return "[HASH ID] ممكن RIPEMD-128 أو MySQL old PASSWORD()\n  " + pref;
                case 48:
                    return "[HASH ID] ممكن RIPEMD-160\n  " + pref;
                default:
                    return "[HASH ID] hex عادي — طول " + len + "\n  " + pref
                            + "\n  لا يطابق طول تجزئة شائعة بوضوح\n"
                            + "  جرّب: hash-identifier";
            }
        }

        // base64-ish
        if (s.matches("[A-Za-z0-9+/=]+") && s.length() >= 20 && !s.matches("[0-9a-fA-F]+")) {
            if (s.length() == 44 && s.endsWith("=")) {
                return "[HASH ID] محتمل Base64 لـ SHA256 (44 حرف)\n"
                        + "  فك الترميز أولاً ثم حلّل كـ SHA256 hex";
            }
            if (s.length() == 24 && s.endsWith("==")) {
                return "[HASH ID] محتمل Base64 لـ MD5 أو SHA1 قصير\n"
                        + "  فك الترميز ثم حلّل";
            }
            return "[HASH ID] محتمل Base64 (طول " + s.length() + ")\n"
                    + "  قد يكون تجزئة مرمّزة — فك الترميز أولاً";
        }

        // bcrypt without $ prefix check already done
        // NTLM (32 hex already caught as MD5 — note ambiguity)
        if (s.matches("[0-9a-fA-F]{32}")) {
            return "[HASH ID] MD5 أو NTLM (32 hex — غير ممكن التفريق بالطول)\n"
                    + "  NTLM يبدأ غالباً بـ aad3b435b51404eeaad3b435b51404ee للـ LM empty\n"
                    + "  john: --format=nt / --format=raw-md5\n"
                    + "  hashcat: -m 1000 (NTLM) أو -m 0 (MD5)";
        }

        // MySQL old PASSWORD() 16 hex * 2 = 40? actually 16 chars sometimes
        if (s.matches("[0-9a-fA-F]{16}")) {
            return "[HASH ID] محتمل MySQL old PASSWORD() (16 hex) أو half-hash\n"
                    + "  john: --format=raw-md5 (إن كان نصف MD5)";
        }

        // phpass $P$ already handled
        //Drupal $S$ 
        if (s.startsWith("$S$")) {
            return "[HASH ID] Drupal 7+ SHA512 (phash)\n"
                    + "  john: --format=drupal7\n  hashcat: -m 7900";
        }

        // Joomla 2.5/3.x md5
        if (s.matches("[0-9a-fA-F]{32}:\\d+")) {
            return "[HASH ID] Joomla 2.5/3.x (md5:salt)\n"
                    + "  john: --format=joomla\n  hashcat: -m 11";
        }

        // Django
        if (s.startsWith("pbkdf2_sha256$")) {
            return "[HASH ID] Django PBKDF2-SHA256\n"
                    + "  john: --format=django\n  hashcat: -m 10000";
        }

        // Rails
        if (s.startsWith("$2a$") || s.matches("\\$\\d\\$\\d\\$.*")) {
            // already handled bcrypt variants above; catch generic
        }

        // crc32 variants
        if (s.matches("[0-9a-fA-F]{8}")) {
            return "[HASH ID] CRC32 (8 hex)\n  ملاحظة: بجوارية — ليست تجزئة أمان";
        }

        // Unix crypt $1$ handled; DES crypt 13 chars
        if (s.length() == 13 && s.matches("[./0-9A-Za-z]{13}")) {
            return "[HASH ID] Unix crypt DES (13 حرف)\n"
                    + "  ملاحظة: قديم وضعيف\n  john: --format=descrypt\n  hashcat: -m 1500";
        }

        // scrypt $7$
        if (s.startsWith("$7$")) {
            return "[HASH ID] scrypt (crypto$)\n  john: --format=scrypt";
        }

        // GOST
        if (s.length() == 64 && s.matches("[0-9a-fA-F]+")) {
            // already SHA256; mention ambiguity
        }

        // final fallback
        return "[HASH ID] غير معروف — طول " + s.length()
                + "\n  الصيغة: " + (s.startsWith("$") ? "unix-crypt-like" :
                (s.matches("[0-9a-fA-F]+") ? "hex" :
                (s.matches("[A-Za-z0-9+/=]+") ? "base64-ish" : "mixed")))
                + "\n  جرّب hash-identifier أو unhash.org\n"
                + "  john --format=list لعرض الصيغ المتاحة";
    }

    // ============================================== 7 HTTP REPEATER
    static String sendRaw(String raw) {
        try {
            // normalize line endings
            raw = raw.replace("\r\n", "\n").replace("\r", "\n");
            int firstNl = raw.indexOf('\n');
            if (firstNl < 0) return "[!] لا يوجد سطر طلب";
            String requestLine = raw.substring(0, firstNl).trim();
            String[] parts = requestLine.split("\\s+");
            if (parts.length < 2) return "[!] سطر طلب غير صالح: " + requestLine;
            String method = parts[0];
            String path = parts[1];

            // headers until blank line
            String[] lines = raw.split("\n", -1);
            String host = null;
            int port = 80;
            boolean https = false;
            int i = 1;
            StringBuilder headerBlock = new StringBuilder();
            for (; i < lines.length; i++) {
                if (lines[i].trim().isEmpty()) break;
                headerBlock.append(lines[i]).append("\r\n");
                if (lines[i].toLowerCase(Locale.US).startsWith("host:")) {
                    host = lines[i].substring(5).trim();
                }
            }
            StringBuilder body = new StringBuilder();
            for (int j = i + 1; j < lines.length; j++) {
                body.append(lines[j]);
                if (j < lines.length - 1) body.append('\n');
            }

            if (host == null) return "[!] لا يوجد Host header";
            // parse host:port
            String hostname = host;
            if (host.contains(":")) {
                String[] hp = host.split(":", 2);
                hostname = hp[0];
                try { port = Integer.parseInt(hp[1]); } catch (Throwable ignored) {}
            } else {
                // guess https if 443 mentioned or path starts with https
                port = 80;
            }

            String ip = resolve(hostname);
            if (ip == null) return "[!] تعذّر حل Host: " + hostname;

            URL u = new URL((https ? "https" : "http") + "://" + ip + ":" + port + path);
            HttpURLConnection c = (HttpURLConnection) u.openConnection();
            c.setConnectTimeout(5000);
            c.setReadTimeout(8000);
            c.setRequestMethod(method);
            c.setInstanceFollowRedirects(false);

            // apply headers except Host (we set URL host) and Content-Length
            for (String h : headerBlock.toString().split("\r\n")) {
                if (h.isEmpty()) continue;
                int ci = h.indexOf(':');
                if (ci < 0) continue;
                String name = h.substring(0, ci).trim();
                String value = h.substring(ci + 1).trim();
                if (name.equalsIgnoreCase("Host")) {
                    // still set it to original for virtual hosts
                    c.setRequestProperty("Host", host);
                    continue;
                }
                if (name.equalsIgnoreCase("Content-Length")) continue;
                try {
                    c.setRequestProperty(name, value);
                } catch (Throwable ignored) {}
            }

            if (body.length() > 0 && !"GET".equals(method) && !"HEAD".equals(method)) {
                c.setDoOutput(true);
                c.getOutputStream().write(body.toString().getBytes("UTF-8"));
                c.getOutputStream().flush();
            }

            int code = c.getResponseCode();
            StringBuilder resp = new StringBuilder();
            resp.append("[HTTP REPEATER]\n");
            resp.append("→ ").append(method).append(' ').append(path)
                    .append(" (").append(hostname).append(':').append(port).append(")\n\n");
            resp.append("← HTTP ").append(code).append(' ')
                    .append(c.getResponseMessage()).append('\n');
            for (java.util.Map.Entry<String, List<String>> e : c.getHeaderFields().entrySet()) {
                if (e.getKey() == null) continue;
                for (String v : e.getValue()) {
                    resp.append(e.getKey()).append(": ").append(v).append('\n');
                }
            }
            resp.append('\n');
            // body
            try {
                InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
                if (in != null) {
                    ByteArrayOutputStream bo = new ByteArrayOutputStream();
                    byte[] buf = new byte[4096];
                    int n, total = 0;
                    while ((n = in.read(buf)) > 0 && total < 80000) {
                        bo.write(buf, 0, n);
                        total += n;
                    }
                    String b = bo.toString("UTF-8");
                    resp.append(clip(b, 4000));
                    if (b.length() > 4000) resp.append("\n… [موصّل]");
                }
            } catch (Throwable ignored) {}
            c.disconnect();
            return resp.toString();
        } catch (Throwable t) {
            return "[!] خطأ: " + t;
        }
    }

    // ============================================== 8 PRO TOOL GUIDE
    static void showGuide(final Activity a, final TextView out, final TextView status) {
        final String guide =
                "══════════════════════════════════\n" +
                "📖 دليل أدوات المحترفين — Kali / Termux\n" +
                "══════════════════════════════════\n\n" +
                "هالأدوات حجمها كبير وتحتاج بيئة Linux كاملة.\n" +
                "شغّلها على جهاز كمبيوتر أو Termux مع Kali chroot.\n\n" +

                "── 1. Burp Suite Pro (Proxy + Scanner) ──\n" +
                "• حمّل: portswigger.net/burp/releases\n" +
                "• التشغيل: java -jar burpsuite_pro.jar\n" +
                "• الإعداد: Proxy → Options → 127.0.0.1:8080\n" +
                "• الهاتف: نفس الشبكة → WiFi Proxy → IP الكمبيوتر:8080\n" +
                "• ثم افتح burp مصغّر في المتصفح (http://burp)\n\n" +

                "── 2. OWASP ZAP (بديل مجاني) ──\n" +
                "• Kali: sudo apt install zaproxy\n" +
                "• أو: snap install zaproxy\n" +
                "• التشغيل: zaproxy\n" +
                "•.quick scan: Quick Start → Automated Scan\n" +
                "• للوكيل: Options → Proxy → 8080\n\n" +

                "── 3. Nuclei (فحص بالقوالب) ──\n" +
                "• Kali: sudo apt install nuclei\n" +
                "• أو: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest\n" +
                "• تحديث القوالب: nuclei -update-templates\n" +
                "• الفحص: nuclei -u http://target -severity critical,high\n" +
                "• بالكوكيز: nuclei -u http://target -H 'Cookie: sid=xxx'\n" +
                "• دليل القوالب: github.com/projectdiscovery/nuclei-templates\n\n" +

                "── 4. SQLmap (استخراج SQL Injection) ──\n" +
                "• Kali: sudo apt install sqlmap\n" +
                "• التشغيل: sqlmap -u 'http://target/?id=1' --batch\n" +
                "• بالكوكيز: sqlmap -u '...' --cookie='sid=x' --batch\n" +
                "• قاعدة بيانات: sqlmap -u '...' --dbs --batch\n" +
                "• جداول: sqlmap -u '...' -D dbname --tables --batch\n" +
                "• تحذير: لا تشغّل على أهداف غير تملكها\n\n" +

                "── 5. Ffuf (كشف المسارات الأسرع) ──\n" +
                "• Kali: sudo apt install ffuf\n" +
                "• التشغيل: ffuf -u http://target/FUZZ -w wordlist.txt\n" +
                "• extensions: ffuf -u http://target/FUZZ -w wl -e .php,.html,.bak\n" +
                "• recursive: ffuf -u http://target/FUZZ -w wl -recursion -recursion-depth 2\n" +
                "• wordlist الذهبي: /usr/share/seclists/Discovery/Web-Content/common.txt\n\n" +

                "── 6. Gobuster ──\n" +
                "• Kali: sudo apt install gobuster\n" +
                "• مسارات: gobuster dir -u http://target -w wordlist.txt\n" +
                "• DNS: gobuster dns -d target.com -w wordlist.txt\n" +
                "• vhost: gobuster vhost -u http://target -w wordlist.txt\n\n" +

                "── 7. Nikto (فحص خادم ويب) ──\n" +
                "• Kali: sudo apt install nikto\n" +
                "• التشغيل: nikto -h http://target\n" +
                "• منفذ محدد: nikto -h http://target:8080\n" +
                "• تجاهل SSL: nikto -h https://target -ssl\n\n" +

                "── 8. WPScan (ووردبريس) ──\n" +
                "• Kali: sudo apt install wpscan\n" +
                "• المستخدمون: wpscan --url http://target --enumerate u\n" +
                "• الإضافات: wpscan --url http://target --enumerate p\n" +
                "• الثغرات: wpscan --url http://target --enumerate vp\n" +
                "• API: wpscan --url http://target --api-token YOUR_TOKEN\n" +
                "  (wpvulndb.com → API token مجاني)\n\n" +

                "── 9. Metasploit Framework ──\n" +
                "• Kali: sudo apt install metasploit-framework\n" +
                "• التشغيل: msfconsole\n" +
                "• البحث: search type:exploit apache 2.4\n" +
                "• الاستخدام:\n" +
                "  use exploit/multi/http/apache_mod_cgi_bash_exec\n" +
                "  set RHOSTS target\n" +
                "  set LHOST your_ip\n" +
                "  run\n" +
                "• تحديث: sudo msfupdate\n" +
                "• تحذير: للتعلم على Metasploitable/HTB فقط\n\n" +

                "── 10. BloodHound (Active Directory) ──\n" +
                "• يتطلب: Linux + Neo4j + SharpHound\n" +
                "• Kali: sudo apt install bloodhound\n" +
                "• تشغيل قاعدة البيانات:\n" +
                "  sudo neo4j console   (user: neo4j / pass: neo4j)\n" +
                "• جمع البيانات (من جهاز ويندوز ضمن النطاق):\n" +
                "  SharpHound.exe -c All\n" +
                "• ثم: bloodhound-python -u user -p pass -d domain -ns dc_ip\n" +
                "• التشغيل: bloodhound (واجهة محلية :7474)\n" +
                "• الاستعلامات: All Shortest Paths to Domain Admins\n\n" +

                "── 11. Mimikatz (كلمات مرور ويندوز) ──\n" +
                "• على ويندوز بصلاحية Admin (للاختبار):\n" +
                "  mimikatz.exe\n" +
                "  privilege::debug\n" +
                "  sekurlsa::logonpasswords\n" +
                "  lsadump::sam\n" +
                "• Linux (pypykatz): pip install pypykatz\n" +
                "  pypykatz lsa minidump file.dmp\n" +
                "• تحذير: للاختبار المصرّح فقط على أنظمتك\n\n" +

                "── 12. LinPEAS / WinPEAS ──\n" +
                "• LinPEAS (Linux):\n" +
                "  curl -L peass.sh | sh   (أو حمّل من github.com/peass-ng/PEASS-ng)\n" +
                "• WinPEAS (ويندوز):\n" +
                "  حمّل WinPEAS.exe من نفس المستودع وشغّله\n" +
                "• الهدف: تقييم صلاحيات محلية بعد الحصول على وصول\n" +
                "• القراءة: ابحث عن SUID/ sudo/ capabilities/ tokens\n\n" +

                "── 13. Ghidra / IDA Pro (RE) ──\n" +
                "• Ghidra (مجاني): ghidra-sre.org\n" +
                "  التشغيل: ./ghidraRun\n" +
                "• IDA Pro (تجاري): hex-rays.com/ida-pro\n" +
                "• radare2 (مجاني CLI):\n" +
                "  Kali: sudo apt install radare2\n" +
                "  r2 -A ./binary    (تحليل كامل)\n" +
                "  pdf @main        (عرض الدالة main)\n" +
                "  /R pop rdi       (بحث عن ROP gadgets)\n" +
                "• rizin ( Fork حديث): sudo apt install rizin\n" +
                "  rizin -A ./binary\n\n" +

                "── 14. John the Ripper ──\n" +
                "• Kali: sudo apt install john\n" +
                "• كلمة واحدة: john --format=raw-md5 hash.txt\n" +
                "• قاموس: john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt\n" +
                "• استخراج من نظام: john --format=nt hash.txt\n" +
                "• لكل الصيغ: john --format=list\n" +
                "• jumbo: github.com/openwall/john\n\n" +

                "── 15. Hashcat ──\n" +
                "• Kali: sudo apt install hashcat\n" +
                "• MD5: hashcat -m 0 hash.txt rockyou.txt\n" +
                "• SHA1: hashcat -m 100 hash.txt rockyou.txt\n" +
                "• SHA256: hashcat -m 1400 hash.txt rockyou.txt\n" +
                "• NTLM: hashcat -m 1000 hash.txt rockyou.txt\n" +
                "• bcrypt: hashcat -m 3200 hash.txt rockyou.txt\n" +
                "• WPA: hashcat -m 22000 hash.hc22000 rockyou.txt\n" +
                "• GPU: hashcat -I  (عرض الأجهزة)\n" +
                "• محرك: hashcat -m 0 -a 0 hash.txt wordlist.txt\n\n" +

                "── 16. Responder / CrackMapExec ──\n" +
                "• Responder (LLMNR/NBT-NS poisoning):\n" +
                "  Kali: sudo apt install responder\n" +
                "  responder -I eth0 -wrf\n" +
                "• CrackMapExec:\n" +
                "  pip install crackmapexec\n" +
                "  cme smb target -u user -p pass\n" +
                "  cme smb target --shares\n\n" +

                "── 17. Impacket ──\n" +
                "• pip install impacket\n" +
                "• psexec.py domain/user:pass@target\n" +
                "• secretsdump.py domain/user:pass@target\n" +
                "• GetUserSPNs.py domain/user:pass -dc-ip dc\n" +
                "• GetNPUsers.py domain/user -no-pass -usersfile users.txt\n\n" +

                "── 18. Wireshark / Tcpdump ──\n" +
                "• Kali: sudo apt install wireshark\n" +
                "• CLI: sudo tcpdump -i eth0 -w capture.pcap\n" +
                "• فلتر Wireshark: http.request.method == \"POST\"\n" +
                "• فلتر: tcp.port == 445 || tcp.port == 3389\n" +
                "• تحليل TLS: ssl.handshake.type == 1\n\n" +

                "── 19. Aircrack-ng (WiFi) ──\n" +
                "• يتطلب بطاقة تدعم monitor mode\n" +
                "• sudo airmon-ng start wlan0\n" +
                "• sudo airodump-ng wlan0mon\n" +
                "• sudo aircrack-ng -w wordlist.txt capture.cap\n" +
                "• WPA: aircrack-ng -w rockyou.txt -b BSSID capture.cap\n\n" +

                "── 20. GoPhish (تصيد) ──\n" +
                "• حمّل: getphish.com\n" +
                "• ./gophish\n" +
                "• الواجهة: https://localhost:3343 (admin/gophish)\n" +
                "• أنشئ Campaign → Sending Profile → Template\n" +
                "• للتدريب: ثبّته على سيرفرك واختبر على نفسك\n\n" +

                "══════════════════════════════════\n" +
                "🎯 منهجية المحترف:\n" +
                "1. Recon  → Nmap + Amass + httpx\n" +
                "2. Scan   → Nuclei + Nikto + custom\n" +
                "3. Exploit→ Metasploit (بعد التأكد من الإذن)\n" +
                "4. Post   → LinPEAS → privesc → loot\n" +
                "5. Report → توثيق كل خطوة بالوقت والأدلة\n" +
                "══════════════════════════════════\n" +
                "⚠ استخدم الأدوات على أنظمة تملكها أو\n" +
                "  تملك إذناً كتابياً باختبارها فقط.\n";

        post(a, out, "\n" + guide + "\n");
        post(a, status, "✓ الدليل معروض — اسحب للأسفل");
    }
}
