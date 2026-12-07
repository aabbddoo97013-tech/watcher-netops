package com.ownkit.netops;

import java.net.URL;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.security.cert.X509Certificate;

/** Web application recon — real HTTP against live targets. */
final class Tweb {
    private Tweb() {}

    static final String UA = "Mozilla/5.0 (Linux; Android 13) NetOps-Watcher/3.14";

    static String fetch(String url, int timeout) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(timeout);
        c.setReadTimeout(timeout);
        c.setRequestProperty("User-Agent", UA);
        c.setInstanceFollowRedirects(false);
        int code = c.getResponseCode();
        StringBuilder hdr = new StringBuilder();
        for (String k : c.getHeaderFields().keySet()) {
            if (k == null) continue;
            for (String v : c.getHeaderFields().get(k)) {
                hdr.append(k).append(": ").append(v).append("\n");
            }
        }
        InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
        String body = "";
        if (in != null) {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n, tot = 0;
            while ((n = in.read(buf)) > 0 && tot < 256 * 1024) { bo.write(buf, 0, n); tot += n; }
            in.close();
            body = new String(bo.toByteArray(), Charset.forName("UTF-8"));
        }
        c.disconnect();
        return "HTTP " + code + "\n" + hdr + "\n" + body;
    }

    static int codeOf(String url, int timeout) {
        try {
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(timeout);
            c.setReadTimeout(timeout);
            c.setRequestMethod("GET");
            c.setRequestProperty("User-Agent", UA);
            c.setInstanceFollowRedirects(false);
            int code = c.getResponseCode();
            c.disconnect();
            return code;
        } catch (Exception e) { return -1; }
    }

    static String dirbrute(String target) throws Exception {
        String base = ProSuite.baseOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" CONTENT DISCOVERY → ").append(base).append("\n");
        String[] word = {
            "admin","login","wp-admin","wp-login.php","administrator","dashboard","console",
            "api","api/v1","api/v2","v1","v2","graphql","swagger","docs","redoc",
            "backup","backups","bak","old","tmp","temp","test","dev","staging",
            ".git",".git/HEAD",".env",".env.backup",".DS_Store",".htaccess",".htpasswd",
            "robots.txt","sitemap.xml","security.txt",".well-known/security.txt",
            "phpinfo.php","info.php","test.php","debug","trace","actuator","actuator/health",
            "server-status","server-info",".aws/credentials","config.php","config.json",
            "wp-config.php.bak","wp-config.php~","db.php","database.sql","dump.sql",
            "uploads","files","media","static","assets","public","private","secret",
            "hidden","internal","panel","manager","cpanel","webmail","mail","phpmyadmin",
            "adminer.php","solr","jmx-console","manager/html","host-manager",
            "cgi-bin","scripts","bin","include","includes","lib","vendor","node_modules",
            "package.json","composer.json","yarn.lock",".svn/entries",".hg","CVS",
            "crossdomain.xml","clientaccesspolicy.xml","favicon.ico","readme.md","README.md",
            "CHANGELOG.md","license","LICENSE","backup.zip","backup.tar.gz","site.zip",
            "www.zip","source.zip","web.zip","db.zip","sql.zip","dump.zip",
            "api/docs","api/swagger","swagger.json","openapi.json","graphql/console",
            "metrics","prometheus","health","healthz","ready","status","info",
            "console/login","manager/console","jolokia","hawtio","kibana","grafana",
            "admin/login","admin/dashboard","user/login","auth/login","signin","signup",
            "register","forgot","reset","password","account","profile","settings",
            "search","query","export","import","upload","download","report","reports",
            "log","logs","logging","error","errors","debug/","_debug","trace.axd",
            "elmah","glimpse","browser","wp-content/debug.log","debug.log","app.log",
            "storage/logs/laravel.log","var/log","proc/self/environ"
        };
        final String fBase = base;
        final List<String> hits = Collections.synchronizedList(new ArrayList<String>());
        int baseline = codeOf(base + "___no_such_path_999___", 5000);
        sb.append("  baseline 404 → ").append(baseline).append("\n");
        ExecutorService pool = Executors.newFixedThreadPool(24);
        List<Future<?>> fs = new ArrayList<Future<?>>();
        for (final String w : word) {
            fs.add(pool.submit(new Runnable() {
                @Override public void run() {
                    int c = codeOf(fBase + w, 5000);
                    if (c > 0 && c != 404 && c != baseline && c != 400 && c != -1) {
                        if (c == 200 || c == 204 || c == 301 || c == 302 || c == 307
                                || c == 401 || c == 403 || c == 405 || c == 500 || c == 308) {
                            hits.add(c + "  " + fBase + w);
                        }
                    }
                }
            }));
            if (fs.size() >= 100) { ProSuite.await(fs); fs.clear(); }
        }
        ProSuite.await(fs);
        pool.shutdown();
        try { pool.awaitTermination(90, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
        Collections.sort(hits);
        sb.append("  hits: ").append(hits.size()).append("\n");
        for (String h : hits) sb.append("    ").append(h).append("\n");
        if (hits.isEmpty()) sb.append("  لا مسار يختلف عن 404.\n");
        return sb.toString();
    }

    static String nikto(String target) throws Exception {
        String origin = ProSuite.originOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" WEB AUDIT (Nikto-class) → ").append(origin).append("\n");
        // methods
        String[] methods = {"OPTIONS", "TRACE", "PUT", "DELETE", "PROPFIND", "TRACK"};
        for (String m : methods) {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(origin + "/").openConnection();
                c.setRequestMethod(m);
                c.setConnectTimeout(5000);
                c.setReadTimeout(5000);
                c.setRequestProperty("User-Agent", UA);
                int code = c.getResponseCode();
                c.disconnect();
                if (code > 0 && code != 405 && code != 501 && code != -1) {
                    sb.append("  ⚠ method ").append(m).append(" → ").append(code).append("\n");
                }
            } catch (Exception ignored) {}
        }
        // dangerous paths
        String[] paths = {
            "/.git/HEAD", "/.env", "/phpinfo.php", "/info.php", "/server-status",
            "/.DS_Store", "/backup.sql", "/wp-config.php.bak", "/.htaccess",
            "/.svn/entries", "/actuator/env", "/jmx-console/", "/manager/html",
            "/.aws/credentials", "/config.php~", "/debug/default/view",
            "/_profiler", "/elmah.axd", "/web.config", "/crossdomain.xml"
        };
        for (String p : paths) {
            int c = codeOf(origin + p, 5000);
            if (c == 200 || c == 401 || c == 403 || c == 301 || c == 302) {
                sb.append("  ⚠ ").append(p).append(" → ").append(c).append("\n");
            }
        }
        // headers missing
        try {
            String r = fetch(origin + "/", 6000);
            String lower = r.toLowerCase(Locale.US);
            sb.append("  ── security headers ──\n");
            if (!lower.contains("x-frame-options") && !lower.contains("content-security-policy"))
                sb.append("  ⚠ missing X-Frame-Options / CSP (clickjacking)\n");
            if (!lower.contains("x-content-type-options"))
                sb.append("  ⚠ missing X-Content-Type-Options\n");
            if (!lower.contains("strict-transport-security") && origin.startsWith("https"))
                sb.append("  ⚠ missing HSTS\n");
            if (lower.contains("server:"))
                sb.append("  · Server header leaked (fingerprint)\n");
            if (lower.contains("x-powered-by:"))
                sb.append("  ⚠ X-Powered-By leaked\n");
        } catch (Exception e) {
            sb.append("  header fetch ✗ ").append(e.getMessage()).append("\n");
        }
        sb.append("  (Nikto-class only — لا استغلال)\n");
        return sb.toString();
    }

    static String nuclei(String target) throws Exception {
        String origin = ProSuite.originOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" TEMPLATE SCAN (Nuclei-class) → ").append(origin).append("\n");
        int findings = 0;
        // tech-specific probes
        String[][] probes = {
            {"Spring Actuator", "/actuator/health", "200"},
            {"Spring Env", "/actuator/env", "200"},
            {"Swagger UI", "/swagger-ui.html", "200"},
            {"Swagger JSON", "/v2/api-docs", "200"},
            {"GraphQL", "/graphql", "200"},
            {"Grafana", "/login", "200"},
            {"phpMyAdmin", "/phpmyadmin/", "200"},
            {"Adminer", "/adminer.php", "200"},
            {"Git exposure", "/.git/HEAD", "200"},
            {"ENV exposure", "/.env", "200"},
            {"DS_Store", "/.DS_Store", "200"},
            {"Backup file", "/backup.zip", "200"},
            {"Debug log", "/wp-content/debug.log", "200"},
            {"Jenkins", "/script", "200"},
            {"Tomcat manager", "/manager/html", "401"},
            {"WP login", "/wp-login.php", "200"},
            {"User enum", "/?author=1", "200"},
            {"XML-RPC", "/xmlrpc.php", "200"},
            {"Server-status", "/server-status", "200"},
            {"Exposed .git config", "/.git/config", "200"},
        };
        for (String[] p : probes) {
            int c = codeOf(origin + p[1], 5000);
            boolean hit = false;
            if ("200".equals(p[2])) hit = (c == 200);
            else if ("401".equals(p[2])) hit = (c == 401 || c == 200);
            if (hit) {
                findings++;
                sb.append("  [HIGH] ").append(p[0]).append("  ").append(p[1]).append(" → ").append(c).append("\n");
            }
        }
        // reflected XSS probe (safe detection marker)
        try {
            String marker = "w4tch3rXSS" + System.currentTimeMillis() % 100000;
            String url = origin + "/?q=" + marker;
            String r = fetch(url, 6000);
            if (r.contains(marker)) {
                // check if reflected unencoded in body
                sb.append("  [INFO] query param reflected (test XSS manually with payload)\n");
                findings++;
            }
        } catch (Exception ignored) {}
        // open redirect probe
        try {
            String url = origin + "/?next=https://evil.example";
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            c.setInstanceFollowRedirects(false);
            c.setRequestProperty("User-Agent", UA);
            int code = c.getResponseCode();
            String loc = c.getHeaderField("Location");
            c.disconnect();
            if ((code == 301 || code == 302 || code == 307 || code == 308)
                    && loc != null && loc.contains("evil.example")) {
                sb.append("  [HIGH] Open Redirect via next=\n");
                findings++;
            }
        } catch (Exception ignored) {}
        sb.append("  total findings: ").append(findings).append("\n");
        if (findings == 0) sb.append("  لا إيجابيات في القوالب المضمنة.\n");
        return sb.toString();
    }

    static String headersTech(String target) throws Exception {
        String url = ProSuite.normalizeTarget(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" HEADERS + TECH → ").append(url).append("\n");
        String r = fetch(url, 8000);
        int nl = r.indexOf('\n');
        String status = nl > 0 ? r.substring(0, nl) : r;
        String rest = nl > 0 ? r.substring(nl + 1) : "";
        // split headers/body roughly — first blank line
        int blank = rest.indexOf("\n\n");
        String headers = blank >= 0 ? rest.substring(0, blank) : rest;
        String body = blank >= 0 ? rest.substring(blank + 2) : "";
        sb.append("  ").append(status).append("\n");
        sb.append("  ── headers ──\n");
        for (String line : headers.split("\n")) {
            if (!line.trim().isEmpty()) sb.append("    ").append(line.trim()).append("\n");
        }
        sb.append("  ── tech fingerprint ──\n");
        String H = headers.toLowerCase(Locale.US);
        String B = body.toLowerCase(Locale.US);
        if (H.contains("server: apache")) sb.append("    · Apache\n");
        if (H.contains("server: nginx")) sb.append("    · Nginx\n");
        if (H.contains("server: cloudflare")) sb.append("    · Cloudflare\n");
        if (H.contains("server: iis") || H.contains("microsoft-iis")) sb.append("    · IIS\n");
        if (H.contains("x-powered-by: php")) sb.append("    · PHP\n");
        if (H.contains("x-powered-by: asp.net")) sb.append("    · ASP.NET\n");
        if (H.contains("x-powered-by: express")) sb.append("    · Express (Node)\n");
        if (H.contains("x-generator: wordpress") || B.contains("wp-content") || B.contains("wp-includes"))
            sb.append("    · WordPress\n");
        if (B.contains("drupal-settings-json") || H.contains("x-drupal")) sb.append("    · Drupal\n");
        if (B.contains("joomla") || H.contains("x-joomla")) sb.append("    · Joomla\n");
        if (H.contains("cf-ray")) sb.append("    · Cloudflare CDN\n");
        if (H.contains("x-amz-cf")) sb.append("    · AWS CloudFront\n");
        if (H.contains("x-vercel")) sb.append("    · Vercel\n");
        if (H.contains("x-goog-")) sb.append("    · Google Cloud\n");
        if (B.contains("__next") || B.contains("__nuxt")) sb.append("    · Next/Nuxt SPA\n");
        if (B.contains("react") || B.contains("_reactroot")) sb.append("    · React\n");
        if (B.contains("csrfmiddlewaretoken")) sb.append("    · Django\n");
        if (B.contains("laravel_session")) sb.append("    · Laravel\n");
        if (B.contains("aravel")) sb.append("    · Laravel (hint)\n");
        if (H.contains("set-cookie: jsessionid")) sb.append("    · Java Servlet\n");
        if (H.contains("set-cookie: phpsessid")) sb.append("    · PHP session\n");
        if (H.contains("set-cookie: asp.net_sessionid")) sb.append("    · ASP.NET session\n");
        if (body.length() > 0) sb.append("    body bytes≈ ").append(body.length()).append("\n");
        return sb.toString();
    }

    static String tlsCert(String target) throws Exception {
        String host = ProSuite.hostOf(target);
        int port = 443;
        String lower = target.toLowerCase(Locale.US);
        if (lower.startsWith("http:") && !lower.startsWith("https")) {
            // try anyway on 443
        }
        StringBuilder sb = new StringBuilder();
        sb.append(" TLS CERT → ").append(host).append(":").append(port).append("\n");
        try {
            TrustManager[] trustAll = new TrustManager[]{ new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) {}
                public void checkServerTrusted(X509Certificate[] c, String a) {}
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }};
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, trustAll, new java.security.SecureRandom());
            SSLSocketFactory f = ctx.getSocketFactory();
            SSLSocket s = (SSLSocket) f.createSocket();
            s.setSoTimeout(8000);
            s.connect(new InetSocketAddress(host, port), 8000);
            s.startHandshake();
            java.security.cert.Certificate[] certs = s.getSession().getPeerCertificates();
            if (certs.length > 0 && certs[0] instanceof X509Certificate) {
                X509Certificate c = (X509Certificate) certs[0];
                sb.append("  subject: ").append(c.getSubjectDN()).append("\n");
                sb.append("  issuer:  ").append(c.getIssuerDN()).append("\n");
                sb.append("  valid:   ").append(c.getNotBefore()).append(" → ").append(c.getNotAfter()).append("\n");
                sb.append("  sigAlg:  ").append(c.getSigAlgName()).append("\n");
                java.util.Calendar cal = java.util.Calendar.getInstance();
                if (c.getNotAfter().before(cal.getTime())) sb.append("  ⚠ EXPIRED\n");
                else {
                    long days = (c.getNotAfter().getTime() - cal.getTimeInMillis()) / 86400000L;
                    sb.append("  days left: ").append(days).append("\n");
                    if (days < 14) sb.append("  ⚠ expires soon\n");
                }
                try {
                    List<String> sans = c.getSubjectAlternativeNames() == null ? Collections.<String>emptyList()
                            : (List<String>) (List<?>) c.getSubjectAlternativeNames();
                    int n = 0;
                    for (Object o : c.getSubjectAlternativeNames()) {
                        java.util.List<?> pair = (java.util.List<?>) o;
                        if (pair.size() >= 2) {
                            sb.append("  SAN: ").append(pair.get(1)).append("\n");
                            if (++n >= 15) break;
                        }
                    }
                } catch (Exception ignored) {}
            }
            sb.append("  protocol: ").append(s.getSession().getProtocol()).append("\n");
            sb.append("  cipher:   ").append(s.getSession().getCipherSuite()).append("\n");
            s.close();
        } catch (Exception e) {
            sb.append("  ✗ ").append(e.getMessage()).append("\n");
        }
        return sb.toString();
    }

    static String adminFinder(String target) throws Exception {
        String origin = ProSuite.originOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" ADMIN FINDER → ").append(origin).append("\n");
        String[] paths = {
            "/admin","/admin/","/administrator","/administrator/","/admin/login",
            "/admin/login.php","/admin.php","/wp-admin/","/wp-admin/admin-ajax.php",
            "/cpanel","/cpanel/","/webmail","/phpmyadmin/","/pma/","/myadmin/",
            "/manager","/manager/html","/console","/dashboard","/controlpanel",
            "/panel","/panel/","/backend","/cms/","/typo3/","/wp-login.php",
            "/user/login","/accounts/login","/auth/login","/signin","/login",
            "/admin/dashboard","/admin/index.php","/ administrator","/moderator",
            "/staff","/internal","/manage","/management","/root","/sysadmin"
        };
        final String fOrigin = origin;
        final List<String> hits = Collections.synchronizedList(new ArrayList<String>());
        ExecutorService pool = Executors.newFixedThreadPool(20);
        List<Future<?>> fs = new ArrayList<Future<?>>();
        for (final String p : paths) {
            fs.add(pool.submit(new Runnable() {
                @Override public void run() {
                    int c = codeOf(fOrigin + p, 5000);
                    if (c == 200 || c == 401 || c == 403 || c == 301 || c == 302) {
                        hits.add(c + "  " + fOrigin + p);
                    }
                }
            }));
        }
        ProSuite.await(fs);
        pool.shutdown();
        try { pool.awaitTermination(60, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
        Collections.sort(hits);
        sb.append("  hits: ").append(hits.size()).append("\n");
        for (String h : hits) sb.append("    ").append(h).append("\n");
        return sb.toString();
    }

    static String sensitiveFiles(String target) throws Exception {
        String origin = ProSuite.originOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" SENSITIVE FILES → ").append(origin).append("\n");
        String[] paths = {
            "/.git/HEAD","/.git/config","/.env","/.env.local","/.env.production",
            "/.env.backup","/.DS_Store","/.svn/entries","/.hg/hgrc","/.idea/workspace.xml",
            "/web.config","/appsettings.json","/config.php","/config.php.bak",
            "/wp-config.php.bak","/wp-config.php~","/configuration.php.bak",
            "/.htaccess","/.htpasswd","/phpinfo.php","/info.php","/test.php",
            "/backup.sql","/dump.sql","/db.sql","/database.sql","/site.sql",
            "/backup.zip","/www.zip","/source.zip","/site.tar.gz",
            "/id_rsa","/.ssh/id_rsa","/.ssh/authorized_keys",
            "/.aws/credentials","/.dockerenv","/docker-compose.yml",
            "/package.json","/composer.json","/yarn.lock","/Gemfile",
            "/README.md","/CHANGELOG.md","/LICENSE","/TODO.md",
            "/debug.log","/error.log","/app.log","/laravel.log",
            "/storage/logs/laravel.log","/var/log/nginx/access.log",
            "/server-status","/server-info","/actuator","/actuator/env",
            "/.well-known/security.txt","/security.txt","/crossdomain.xml"
        };
        final String fOrigin = origin;
        final List<String> hits = Collections.synchronizedList(new ArrayList<String>());
        ExecutorService pool = Executors.newFixedThreadPool(24);
        List<Future<?>> fs = new ArrayList<Future<?>>();
        for (final String p : paths) {
            fs.add(pool.submit(new Runnable() {
                @Override public void run() {
                    int c = codeOf(fOrigin + p, 5000);
                    if (c == 200) hits.add("200  " + fOrigin + p);
                    else if (c == 401 || c == 403) hits.add(c + "  " + fOrigin + p);
                }
            }));
        }
        ProSuite.await(fs);
        pool.shutdown();
        try { pool.awaitTermination(60, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
        Collections.sort(hits);
        sb.append("  found: ").append(hits.size()).append("\n");
        for (String h : hits) sb.append("    ").append(h).append("\n");
        if (hits.isEmpty()) sb.append("  لا ملفات حساسة مكشوفة في القائمة.\n");
        return sb.toString();
    }

    static String sqli(String target) throws Exception {
        String base = ProSuite.baseOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" SQLi ERROR DETECT → ").append(base).append("\n");
        String[] probes = {
            "'", "\"", "1'", "1\"", "1 OR 1=1", "1' OR '1'='1",
            "1 AND 1=1", "1 AND 1=2", "') OR ('1'='1",
            "1 UNION SELECT NULL", "-1 UNION SELECT 1,2,3"
        };
        String[] params = {"id","page","cat","item","product","q","search","user","username","news","article"};
        String[] errSignals = {
            "you have an error in your sql syntax",
            "warning: mysql",
            "unclosed quotation mark",
            "quoted string not properly terminated",
            "sqlstate[",
            "odbc drivers error",
            "postgresql query failed",
            "ora-01756",
            "ora-00933",
            "sqlite exception",
            "microsoft jet database",
            "unclosed quotation",
            "syntax error at or near",
            "pg_query()",
            "mysqli_",
            "pdoexception",
            "sql command not properly ended"
        };
        boolean any = false;
        // baseline
        String url0 = base + "?id=1";
        String body0 = "";
        try { body0 = fetch(url0, 6000).toLowerCase(Locale.US); } catch (Exception ignored) {}
        for (String p : params) {
            for (String probe : probes) {
                try {
                    String url = base + "?" + p + "=" + URLEncoderEncode(probe);
                    String r = fetch(url, 6000);
                    String low = r.toLowerCase(Locale.US);
                    // only check if body changed vs baseline on some probes
                    for (String sig : errSignals) {
                        if (low.contains(sig)) {
                            sb.append("  ⚠ ERROR-BASED  param=").append(p)
                              .append("  probe=").append(probe).append("\n");
                            sb.append("    signal: ").append(sig).append("\n");
                            any = true;
                            break;
                        }
                    }
                    // boolean heuristic: 1=1 vs 1=2 length delta (only if no baseline body)
                    if (p.equals("id") && probe.equals("1 AND 1=1")) {
                        // skip detailed
                    }
                } catch (Exception ignored) {}
            }
        }
        // boolean-based on id
        try {
            String r1 = fetch(base + "?id=1 AND 1=1", 6000);
            String r2 = fetch(base + "?id=1 AND 1=2", 6000);
            int l1 = r1.length(), l2 = r2.length();
            if (Math.abs(l1 - l2) > Math.max(50, l1 / 10)) {
                sb.append("  ⚠ BOOLEAN delta: 1=1 → ").append(l1).append(" bytes, 1=2 → ").append(l2).append(" bytes\n");
                any = true;
            }
        } catch (Exception ignored) {}
        if (!any) sb.append("  لا أخطاء SQL مكتشفة في العينات.\n");
        else sb.append("  (كشف فقط — لا استخراج بيانات)\n");
        return sb.toString();
    }

    static String URLEncoderEncode(String s) {
        try { return java.net.URLEncoder.encode(s, "UTF-8"); }
        catch (Exception e) { return s; }
    }

    static String xss(String target) throws Exception {
        String base = ProSuite.baseOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" XSS REFLECTION DETECT → ").append(base).append("\n");
        String marker = "wtchXSS" + (System.currentTimeMillis() % 1000000);
        String[] params = {"q","s","search","name","id","comment","msg","error","redirect","url","page"};
        boolean any = false;
        for (String p : params) {
            try {
                String url = base + "?" + p + "=" + marker;
                String r = fetch(url, 5000);
                if (r.contains(marker)) {
                    sb.append("  ⚠ reflected in param: ").append(p).append("\n");
                    // check encoding
                    if (r.contains("<" + marker) || r.contains(marker + ">")) {
                        sb.append("    → HTML context (possible XSS)\n");
                    } else {
                        sb.append("    → reflected (verify context manually)\n");
                    }
                    any = true;
                }
            } catch (Exception ignored) {}
        }
        // also try path
        try {
            String r = fetch(base + marker, 5000);
            if (r.contains(marker)) {
                sb.append("  ⚠ reflected in PATH\n");
                any = true;
            }
        } catch (Exception ignored) {}
        if (!any) sb.append("  لا انعكاس مكتشف للعامل المركّب.\n");
        else sb.append("  (تحقق يدوي من context قبل أي payload)\n");
        return sb.toString();
    }

    static String miscWeb(String target) throws Exception {
        String origin = ProSuite.originOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" REDIRECT / CORS / CRLF → ").append(origin).append("\n");
        // CORS
        try {
            HttpURLConnection c = (HttpURLConnection) new URL(origin + "/").openConnection();
            c.setConnectTimeout(6000);
            c.setReadTimeout(6000);
            c.setRequestProperty("Origin", "https://evil.example");
            c.setRequestProperty("User-Agent", UA);
            c.getResponseCode();
            String acao = c.getHeaderField("Access-Control-Allow-Origin");
            String acac = c.getHeaderField("Access-Control-Allow-Credentials");
            c.disconnect();
            if (acao != null) {
                sb.append("  ACAO: ").append(acao).append("\n");
                if (acao.contains("*")) sb.append("  ⚠ CORS wide-open *\n");
                if (acao.contains("evil.example")) sb.append("  ⚠ CORS reflects origin (misconfig)\n");
                if (acao.contains("*") && "true".equalsIgnoreCase(acac))
                    sb.append("  ⚠ CORS * with credentials\n");
            } else sb.append("  ACAO: (none)\n");
        } catch (Exception e) {
            sb.append("  CORS ✗\n");
        }
        // Open redirect
        String[] payloads = {
            "/?next=https://evil.example","/?url=https://evil.example",
            "/?redirect=https://evil.example","/?return=https://evil.example",
            "/?rurl=https://evil.example","/?dest=https://evil.example",
            "/?continue=https://evil.example","/?redir=https://evil.example",
            "/?redirect_uri=https://evil.example","/?go=https://evil.example"
        };
        for (String p : payloads) {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(origin + p).openConnection();
                c.setConnectTimeout(5000);
                c.setReadTimeout(5000);
                c.setInstanceFollowRedirects(false);
                c.setRequestProperty("User-Agent", UA);
                int code = c.getResponseCode();
                String loc = c.getHeaderField("Location");
                c.disconnect();
                if ((code >= 300 && code < 400) && loc != null &&
                        (loc.contains("evil.example") || loc.contains("//evil"))) {
                    sb.append("  ⚠ OPEN REDIRECT  ").append(p).append(" → ").append(loc).append("\n");
                }
            } catch (Exception ignored) {}
        }
        // CRLF
        try {
            String url = origin + "/?q=test%0d%0aX-Watcher-Injected:1";
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            c.setInstanceFollowRedirects(false);
            c.getResponseCode();
            String injected = c.getHeaderField("X-Watcher-Injected");
            c.disconnect();
            if (injected != null) sb.append("  ⚠ CRLF header injection possible\n");
            else sb.append("  CRLF: no injection detected\n");
        } catch (Exception e) {
            sb.append("  CRLF test error\n");
        }
        // HTTP request smuggling-ish: CL vs TE echo
        sb.append("  (misconfig detection only)\n");
        return sb.toString();
    }

    static String wp(String target) throws Exception {
        String origin = ProSuite.originOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" WORDPRESS AUDIT → ").append(origin).append("\n");
        // version
        try {
            String body = ProSuite.httpBody(origin + "/", 7000);
            Matcher m = Pattern.compile("content=[\"']WordPress\\s*([0-9.]+)").matcher(body);
            if (m.find()) {
                sb.append("  version: ").append(m.group(1)).append("\n");
                sb.append("  → check wpvulndb for this version\n");
            }
            Matcher m2 = Pattern.compile("/wp-includes/js/wp-embed\\.min\\.js\\?ver=([0-9.]+)").matcher(body);
            if (m2.find()) sb.append("  embed ver: ").append(m2.group(1)).append("\n");
        } catch (Exception ignored) {}
        // users via author
        sb.append("  ── users ──\n");
        for (int i = 1; i <= 10; i++) {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(origin + "/?author=" + i).openConnection();
                c.setConnectTimeout(5000);
                c.setReadTimeout(5000);
                c.setInstanceFollowRedirects(false);
                c.setRequestProperty("User-Agent", UA);
                int code = c.getResponseCode();
                String loc = c.getHeaderField("Location");
                c.disconnect();
                if (code == 200 || code == 301 || code == 302) {
                    String user = "";
                    if (loc != null) {
                        int s = loc.lastIndexOf('/');
                        if (s >= 0) user = loc.substring(s + 1);
                    }
                    if (!user.isEmpty() && !user.contains("author=")) {
                        sb.append("  · user #").append(i).append(": ").append(user).append("\n");
                    } else if (code == 200) {
                        sb.append("  · author=").append(i).append(" exists (200)\n");
                    }
                }
            } catch (Exception ignored) {}
        }
        // xmlrpc
        int xc = codeOf(origin + "/xmlrpc.php", 5000);
        sb.append("  xmlrpc.php → ").append(xc).append(xc == 200 ? " ⚠ enabled (pingback/brute vector)\n" : "\n");
        // readme
        int rc = codeOf(origin + "/readme.html", 5000);
        if (rc == 200) sb.append("  ⚠ readme.html exposed → version leak\n");
        // plugins common
        String[] plugins = {"contact-form-7","woocommerce","elementor","yoast-seo","wpforms-lite",
                "wordfence","really-ssl","akismet","jetpack","wp-super-cache","all-in-one-seo-pack"};
        sb.append("  ── plugins ──\n");
        for (String p : plugins) {
            int c = codeOf(origin + "/wp-content/plugins/" + p + "/readme.txt", 4000);
            if (c == 200) sb.append("  · ").append(p).append(" (readme 200)\n");
        }
        // themes
        String[] themes = {"twentytwentythree","twentytwentyfour","twentytwentyfive","astra","divi","hello-elementor","flatsome"};
        sb.append("  ── themes ──\n");
        for (String t : themes) {
            int c = codeOf(origin + "/wp-content/themes/" + t + "/style.css", 4000);
            if (c == 200) sb.append("  · ").append(t).append("\n");
        }
        return sb.toString();
    }

    static String robots(String target) throws Exception {
        String origin = ProSuite.originOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" ROBOTS / SITEMAP / SECURITY.TXT → ").append(origin).append("\n");
        String[] paths = {"/robots.txt","/sitemap.xml","/sitemap_index.xml","/security.txt","/.well-known/security.txt","/humans.txt"};
        for (String p : paths) {
            try {
                String r = fetch(origin + p, 6000);
                int nl = r.indexOf('\n');
                String status = nl > 0 ? r.substring(0, nl) : r;
                if (status.contains("200")) {
                    int blank = r.indexOf("\n\n");
                    String body = blank >= 0 ? r.substring(blank + 2) : "";
                    if (body.length() > 400) body = body.substring(0, 400) + "…\n";
                    sb.append("  ── ").append(p).append(" ──\n").append(body).append("\n");
                } else {
                    sb.append("  ").append(p).append(" → ").append(status).append("\n");
                }
            } catch (Exception e) {
                sb.append("  ").append(p).append(" ✗\n");
            }
        }
        return sb.toString();
    }

    static String defCreds(String target) throws Exception {
        String origin = ProSuite.originOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" DEFAULT CREDS PROBE → ").append(origin).append("\n");
        sb.append("  (Basic auth / common login forms on YOUR target)\n");
        // HTTP Basic on common paths
        String[][] basics = {
            {"/admin","admin","admin"},{"/admin","admin","password"},
            {"/admin","root","root"},{"/administrator","admin","admin"},
            {"/manager/html","admin","admin"},{"/manager/html","tomcat","tomcat"},
            {"/phpmyadmin/","root",""},{"/phpmyadmin/","root","root"},
            {"/webdav","test","test"},{"/server-status","",""}
        };
        for (String[] b : basics) {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(origin + b[0]).openConnection();
                c.setConnectTimeout(5000);
                c.setReadTimeout(5000);
                c.setRequestProperty("User-Agent", UA);
                if (!b[1].isEmpty() || !b[2].isEmpty()) {
                    String cred = b[1] + ":" + b[2];
                    String enc = android.util.Base64.encodeToString(cred.getBytes("UTF-8"), android.util.Base64.NO_WRAP);
                    c.setRequestProperty("Authorization", "Basic " + enc);
                }
                int code = c.getResponseCode();
                c.disconnect();
                if (code == 200) {
                    sb.append("  ⚠ SUCCESS? ").append(b[0]).append("  ").append(b[1]).append(":").append(b[2]).append(" → 200\n");
                } else if (code == 401) {
                    sb.append("  401 (auth required) ").append(b[0]).append("\n");
                }
            } catch (Exception ignored) {}
        }
        // FTP-style note
        sb.append("  FTP anonymous: جرّب أداة ports على 21 ثم USER anonymous\n");
        sb.append("  Redis/Mongo/ES: جرّب أداة ports ثم PROBE يدوي\n");
        return sb.toString();
    }

    static String repeater(String target) throws Exception {
        int nl = target.indexOf('\n');
        String url = nl >= 0 ? target.substring(0, nl) : target;
        String body = nl >= 0 ? target.substring(nl + 1) : "";
        StringBuilder sb = new StringBuilder();
        sb.append(" HTTP REPEATER → ").append(url).append("\n");
        try {
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(10000);
            c.setRequestProperty("User-Agent", UA);
            c.setRequestProperty("Accept", "*/*");
            if (body != null && !body.isEmpty()) {
                c.setRequestMethod("POST");
                c.setDoOutput(true);
                c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
                c.getOutputStream().write(body.getBytes("UTF-8"));
            } else {
                c.setRequestMethod("GET");
            }
            int code = c.getResponseCode();
            sb.append("  status: ").append(code).append(" ").append(c.getResponseMessage()).append("\n");
            sb.append("  ── response headers ──\n");
            for (String k : c.getHeaderFields().keySet()) {
                if (k == null) continue;
                for (String v : c.getHeaderFields().get(k)) {
                    sb.append("    ").append(k).append(": ").append(v).append("\n");
                }
            }
            InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
            if (in != null) {
                ByteArrayOutputStream bo = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n, tot = 0;
                while ((n = in.read(buf)) > 0 && tot < 64 * 1024) { bo.write(buf, 0, n); tot += n; }
                in.close();
                String resp = new String(bo.toByteArray(), "UTF-8");
                if (resp.length() > 3000) resp = resp.substring(0, 3000) + "\n… truncated";
                sb.append("  ── body ──\n").append(resp).append("\n");
            }
            c.disconnect();
        } catch (Exception e) {
            sb.append("  ✗ ").append(e.getMessage()).append("\n");
        }
        return sb.toString();
    }
}
