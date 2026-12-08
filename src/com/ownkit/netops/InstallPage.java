package com.ownkit.netops;

import android.content.Context;

import java.io.File;
import java.io.FileInputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Locale;

/**
 * InstallPage — خادم صفحة تثبيت محلي على المنفذ 8890.
 *
 * الصفحة تعرض زرَّي تنزيل:
 *   1) GitHub  → أحدث APK من إصدارات المستودع
 *   2) محلي    → بث ملف APK من جهاز المرسل مباشرة عبر الشبكة (بدون إنترنت)
 *
 * تُشغَّل عند فتح شاشة LanShare وتُطفأ بزر إيقاف المستقبِل.
 */
public final class InstallPage {

    public static final int PORT = 8890;

    /** أحدث إصدار APK في المستودع (زر GitHub). */
    public static final String GITHUB_APK =
            "https://github.com/aabbddoo97013-tech/watcher-netops/releases/download/netops-4.6-fix/NetOps-4.6-Fix.apk";

    private static volatile ServerSocket server;
    private static volatile boolean running;

    private InstallPage() {
    }

    public static synchronized boolean start(final Context ctx) {
        if (running) return true;
        try {
            final ServerSocket ss = new ServerSocket(
                    PORT, 50, InetAddress.getByAddress(new byte[]{0, 0, 0, 0}));
            server = ss;
            running = true;
            Thread t = new Thread(new Runnable() {
                @Override public void run() {
                    while (running) {
                        try {
                            final Socket s = ss.accept();
                            Thread h = new Thread(new Runnable() {
                                @Override public void run() {
                                    handle(ctx.getApplicationContext(), s);
                                }
                            }, "install-page-conn");
                            h.setDaemon(true);
                            h.start();
                        } catch (Throwable t) {
                            if (running) {
                                try { Thread.sleep(300); } catch (InterruptedException ignored) {}
                            }
                        }
                    }
                }
            }, "install-page");
            t.setDaemon(true);
            t.start();
            return true;
        } catch (Throwable t) {
            running = false;
            server = null;
            return false;
        }
    }

    public static synchronized void stop() {
        running = false;
        try {
            if (server != null) server.close();
        } catch (Throwable ignored) {
        }
        server = null;
    }

    public static boolean isRunning() {
        return running;
    }

    // ------------------------------------------------------------- handle
    static void handle(Context ctx, Socket s) {
        OutputStream os = null;
        try {
            s.setSoTimeout(10000);
            os = s.getOutputStream();

            String reqLine = readLine(s.getInputStream());
            if (reqLine == null || reqLine.isEmpty()) return;
            // consume headers
            String line;
            while ((line = readLine(s.getInputStream())) != null && !line.isEmpty()) {
                // ignore
            }

            String path = "/";
            String[] parts = reqLine.split(" ");
            if (parts.length >= 2) path = parts[1];
            int qi = path.indexOf('?');
            if (qi >= 0) path = path.substring(0, qi);

            if (path.startsWith("/file") || path.startsWith("/apk")) {
                sendApk(ctx, os);
            } else {
                sendHtml(ctx, os);
            }
        } catch (Throwable ignored) {
        } finally {
            try {
                if (os != null) os.close();
            } catch (Throwable ignored) {
            }
            try {
                s.close();
            } catch (Throwable ignored) {
            }
        }
    }

    // -------------------------------------------------------------- pages
    /** HTML الصفحة (يُستخدم أيضاً من LanShare.installHtml لـ OpsCenter). */
    static String html() {
        Context ctx = NetOpsApp.context();
        long size = -1;
        try {
            if (ctx != null) {
                size = new File(ctx.getApplicationInfo().sourceDir).length();
            }
        } catch (Throwable ignored) {
        }
        String sizeTxt = size > 0
                ? String.format(Locale.US, "%.1f MB", size / 1048576.0) : "—";
        return buildHtml(sizeTxt);
    }

    static void sendHtml(Context ctx, OutputStream os) throws Exception {
        byte[] b = html().getBytes("UTF-8");
        String head = "HTTP/1.1 200 OK\r\n" +
                "Content-Type: text/html; charset=utf-8\r\n" +
                "Content-Length: " + b.length + "\r\n" +
                "Cache-Control: no-store\r\n" +
                "Connection: close\r\n\r\n";
        os.write(head.getBytes("UTF-8"));
        os.write(b);
        os.flush();
    }

    static String buildHtml(String sizeTxt) {
        String html =
                "<!DOCTYPE html>\n" +
                "<html dir=\"rtl\" lang=\"ar\"><head><meta charset=\"utf-8\">\n" +
                "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n" +
                "<title>NetOps — تنزيل</title>\n" +
                "<style>\n" +
                "body{background:#050506;color:#ECECF1;font-family:system-ui,'Segoe UI',sans-serif;" +
                "display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;}\n" +
                ".card{background:#0E0E12;border:1px solid #2A2A33;border-radius:14px;" +
                "padding:30px 24px;max-width:430px;width:92%;text-align:center;" +
                "box-shadow:0 0 40px rgba(201,162,39,.12);}\n" +
                "h1{color:#C9A227;letter-spacing:3px;font-size:26px;margin:0 0 4px;}\n" +
                ".sub{color:#8A8A96;font-size:12px;letter-spacing:1px;margin-bottom:18px;}\n" +
                "p{color:#8A8A96;font-size:14px;line-height:1.7;}\n" +
                ".btn{display:block;padding:16px;margin:14px 0;border-radius:10px;" +
                "text-decoration:none;font-weight:bold;font-size:16px;transition:.15s;}\n" +
                ".btn:active{transform:scale(.98);}\n" +
                ".gh{background:#C9A227;color:#050506;}\n" +
                ".local{background:#39FF14;color:#050506;}\n" +
                ".note{font-size:11px;color:#55555F;margin-top:14px;line-height:1.8;}\n" +
                ".dot{color:#39FF14;}\n" +
                "</style></head><body><div class=\"card\">\n" +
                "<h1>&#x2B22; NETOPS</h1>\n" +
                "<div class=\"sub\">LAN INSTALL &middot; صفحة تثبيت عبر الشبكة</div>\n" +
                "<p>اختر مصدر التنزيل:</p>\n" +
                "<a class=\"btn gh\" href=\"" + GITHUB_APK + "\">&#11015; تنزيل من GitHub</a>\n" +
                "<a class=\"btn local\" href=\"/file\">&#11015; تنزيل من جهاز المرسل &mdash; شبكة محلية</a>\n" +
                "<div class=\"note\">\n" +
                "<span class=\"dot\">&#9679;</span> النسخة المحلية تُبثّ مباشرة من جهاز المرسل عبر الراوتر (بدون إنترنت)<br>\n" +
                "ملف محلي: <b>NetOps.apk</b> &middot; " + sizeTxt + "\n" +
                "</div>\n" +
                "</div></body></html>\n";

        return html;
    }

    static void sendApk(Context ctx, OutputStream os) throws Exception {
        File f = null;
        try {
            f = new File(ctx.getApplicationInfo().sourceDir);
        } catch (Throwable ignored) {
        }
        if (f == null || !f.isFile() || !f.canRead()) {
            // fallback → GitHub
            String head = "HTTP/1.1 302 Found\r\n" +
                    "Location: " + GITHUB_APK + "\r\n" +
                    "Content-Length: 0\r\n" +
                    "Connection: close\r\n\r\n";
            os.write(head.getBytes("UTF-8"));
            os.flush();
            return;
        }
        String head = "HTTP/1.1 200 OK\r\n" +
                "Content-Type: application/vnd.android.package-archive\r\n" +
                "Content-Disposition: attachment; filename=\"NetOps.apk\"\r\n" +
                "Content-Length: " + f.length() + "\r\n" +
                "Cache-Control: no-store\r\n" +
                "Connection: close\r\n\r\n";
        os.write(head.getBytes("UTF-8"));
        os.flush();

        FileInputStream in = new FileInputStream(f);
        try {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                os.write(buf, 0, n);
            }
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }
        os.flush();
    }

    // --------------------------------------------------------------- util
    static String readLine(java.io.InputStream in) {
        try {
            StringBuilder sb = new StringBuilder();
            int c;
            while ((c = in.read()) != -1) {
                if (c == '\n') return sb.toString();
                if (c != '\r') sb.append((char) c);
                if (sb.length() > 8192) return sb.toString();
            }
            return sb.length() > 0 ? sb.toString() : null;
        } catch (Throwable t) {
            return null;
        }
    }
}
