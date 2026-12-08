package com.ownkit.netops;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.util.Log;

import org.json.JSONObject;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * AgentHost — وكيل الاستقبال على المنفذ 8873.
 *
 * يستقبل دعوة LanShare من جهاز آخر على الشبكة المحلية
 * (POST /api/invite) ويفتح رابط صفحة التنزيل تلقائياً على
 * هذا الجهاز — فيظهر زر التنزيل للمستخدم فوراً.
 *
 * يعمل فقط عندما يفتح المستخدم شاشة LanShare (لا يعمل في الخفاء)
 * ويُطفأ بزر «إيقاف المستقبِل».
 */
public final class AgentHost {

    public static final int PORT = 8873;

    private static final String TAG = "NetOpsAgentHost";

    private static volatile ServerSocket server;
    private static volatile boolean running;
    private static volatile Context appCtx;

    private AgentHost() {
    }

    public static synchronized boolean start(final Context ctx) {
        if (running) return true;
        appCtx = ctx.getApplicationContext();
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
                                    handle(s);
                                }
                            }, "agent-host-conn");
                            h.setDaemon(true);
                            h.start();
                        } catch (Throwable t) {
                            if (running) {
                                try { Thread.sleep(300); } catch (InterruptedException ignored) {}
                            }
                        }
                    }
                }
            }, "agent-host");
            t.setDaemon(true);
            t.start();
            Log.i(TAG, "agent listening on :" + PORT);
            return true;
        } catch (Throwable t) {
            Log.w(TAG, "agent start failed: " + t);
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
        Log.i(TAG, "agent stopped");
    }

    public static boolean isRunning() {
        return running;
    }

    // ------------------------------------------------------------- handle
    static void handle(Socket s) {
        OutputStream os = null;
        try {
            s.setSoTimeout(10000);
            java.io.InputStream in = s.getInputStream();
            os = s.getOutputStream();

            String reqLine = InstallPage.readLine(in);
            if (reqLine == null || reqLine.isEmpty()) return;

            Map<String, String> hdrs = new HashMap<String, String>();
            String line;
            while ((line = InstallPage.readLine(in)) != null && !line.isEmpty()) {
                int ci = line.indexOf(':');
                if (ci > 0) {
                    hdrs.put(line.substring(0, ci).trim().toLowerCase(Locale.US),
                            line.substring(ci + 1).trim());
                }
            }

            String[] parts = reqLine.split(" ");
            String method = parts.length > 0 ? parts[0] : "GET";
            String path = parts.length >= 2 ? parts[1] : "/";

            if ("POST".equalsIgnoreCase(method) && path.startsWith("/api/invite")) {
                int len = 0;
                try {
                    String cl = hdrs.get("content-length");
                    if (cl != null) len = Integer.parseInt(cl.trim());
                } catch (NumberFormatException ignored) {
                }
                byte[] body = new byte[Math.min(Math.max(len, 0), 16384)];
                int got = 0;
                while (got < body.length) {
                    int n = in.read(body, got, body.length - got);
                    if (n <= 0) break;
                    got += n;
                }
                String url = "";
                try {
                    if (got > 0) {
                        JSONObject o = new JSONObject(new String(body, 0, got, "UTF-8"));
                        url = o.optString("url", "");
                    }
                } catch (Throwable ignored) {
                }
                if (url.isEmpty()) url = queryParam(path, "url");

                String status = openUrl(url);
                respond(os, "opened".equals(status) ? 200 : 400,
                        "{\"status\":\"" + status + "\"}");
            } else if (path.startsWith("/api/invite")) {
                // GET fallback: /api/invite?url=...
                String status = openUrl(queryParam(path, "url"));
                respond(os, "opened".equals(status) ? 200 : 400,
                        "{\"status\":\"" + status + "\"}");
            } else {
                respond(os, 200,
                        "{\"ok\":true,\"app\":\"NetOps\",\"service\":\"lanshare-agent\"," +
                        "\"agent\":" + PORT + ",\"page\":" + InstallPage.PORT + "}");
            }
        } catch (Throwable t) {
            try {
                respond(os, 400, "{\"status\":\"error\"}");
            } catch (Throwable ignored) {
            }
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

    /** يفتح رابط صفحة التنزيل على هذا الجهاز — يظهر زر التنزيل للمستخدم. */
    static String openUrl(String url) {
        if (url == null || url.trim().isEmpty()) return "missing-url";
        url = url.trim();
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            return "bad-url";
        }
        Context c = appCtx;
        if (c == null) return "no-context";
        try {
            Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            c.startActivity(i);
            Log.i(TAG, "opened install page: " + url);
            return "opened";
        } catch (Throwable t) {
            Log.w(TAG, "open failed: " + t);
            return "no-browser";
        }
    }

    static String queryParam(String path, String name) {
        try {
            int qi = path.indexOf('?');
            if (qi < 0) return "";
            String[] kv = path.substring(qi + 1).split("&");
            for (String p : kv) {
                int eq = p.indexOf('=');
                if (eq > 0 && name.equals(p.substring(0, eq))) {
                    return java.net.URLDecoder.decode(p.substring(eq + 1), "UTF-8");
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    static void respond(OutputStream os, int code, String json) throws Exception {
        if (os == null) return;
        byte[] b = json.getBytes("UTF-8");
        String st = code == 200 ? "200 OK" : (code == 400 ? "400 Bad Request" : "404 Not Found");
        String head = "HTTP/1.1 " + st + "\r\n" +
                "Content-Type: application/json; charset=utf-8\r\n" +
                "Content-Length: " + b.length + "\r\n" +
                "Connection: close\r\n\r\n";
        os.write(head.getBytes("UTF-8"));
        os.write(b);
        os.flush();
    }
}
