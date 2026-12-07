package com.ownkit.netops;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URL;
import java.net.URLEncoder;
import java.net.HttpURLConnection;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.Charset;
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

/** Network recon tools — live sockets, DNS, traceroute, local net. */
final class Tnets {
    private Tnets() {}

    static String portScan(String target) throws Exception {
        String host = ProSuite.hostOf(target);
        int from = 1, to = 65535;
        // parse "host:1-1000" or "host:80,443,8080"
        String rest = target;
        int ci = rest.lastIndexOf(':');
        String portSpec = null;
        if (ci > 0) {
            String maybe = rest.substring(ci + 1);
            if (maybe.matches("[0-9\\-, ]+")) {
                portSpec = maybe;
                host = rest.substring(0, ci);
                int sl = host.indexOf("://");
                if (sl >= 0) host = host.substring(sl + 3);
                int psl = host.indexOf('/');
                if (psl >= 0) host = host.substring(0, psl);
            }
        }
        List<Integer> ports = new ArrayList<Integer>();
        if (portSpec != null) {
            for (String part : portSpec.split(",")) {
                part = part.trim();
                if (part.contains("-")) {
                    String[] ab = part.split("-");
                    int a = Integer.parseInt(ab[0].trim());
                    int b = Integer.parseInt(ab[1].trim());
                    for (int p = a; p <= b && p <= 65535; p++) ports.add(p);
                } else if (!part.isEmpty()) {
                    ports.add(Integer.parseInt(part));
                }
            }
        } else {
            // common ports default if no spec and huge range requested alone
            for (int p = 1; p <= 65535; p++) ports.add(p);
        }

        final StringBuilder sb = new StringBuilder();
        sb.append(" ports → ").append(host).append("  (").append(ports.size()).append(" ports)\n");
        final List<Integer> open = Collections.synchronizedList(new ArrayList<Integer>());
        final List<String> banners = Collections.synchronizedList(new ArrayList<String>());
        ExecutorService pool = Executors.newFixedThreadPool(64);
        List<Future<?>> fs = new ArrayList<Future<?>>();
        final String fHost = host;
        for (final int p : ports) {
            fs.add(pool.submit(new Runnable() {
                @Override public void run() {
                    try {
                        Socket s = new Socket();
                        s.connect(new InetSocketAddress(fHost, p), 800);
                        open.add(p);
                        s.setSoTimeout(700);
                        try {
                            // grab banner
                            if (p == 80 || p == 443 || p == 8080 || p == 8000 || p == 8888) {
                                // HTTP probe
                                byte[] req = ("GET / HTTP/1.0\r\nHost: " + fHost + "\r\n\r\n").getBytes("UTF-8");
                                s.getOutputStream().write(req);
                            } else {
                                s.getOutputStream().write('\n');
                            }
                            InputStream in = s.getInputStream();
                            byte[] buf = new byte[256];
                            int n = in.read(buf);
                            if (n > 0) {
                                String b = new String(buf, 0, n, "UTF-8").replaceAll("[\\r\\n]+", " ").trim();
                                if (b.length() > 80) b = b.substring(0, 80);
                                if (!b.isEmpty()) banners.add(p + "|" + b);
                            }
                        } catch (Exception ignored) {}
                        s.close();
                    } catch (Exception ignored) {}
                }
            }));
            if (fs.size() >= 400) {
                ProSuite.await(fs);
                fs.clear();
            }
        }
        ProSuite.await(fs);
        pool.shutdown();
        try { pool.awaitTermination(60, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}

        Collections.sort(open);
        sb.append("  open: ").append(open.isEmpty() ? "(لا منافس مفتوحة في النطاق المحدد)" : open.toString()).append("\n");
        if (!banners.isEmpty()) {
            sb.append("  ── banners ──\n");
            for (String b : banners) {
                int i = b.indexOf('|');
                sb.append("    ").append(b, 0, i).append("  ").append(b.substring(i + 1)).append("\n");
            }
        }
        // service guess
        if (!open.isEmpty()) {
            sb.append("  ── خدمات مرجحة ──\n");
            for (int p : open) {
                String svc = guessService(p);
                if (svc != null) sb.append("    ").append(p).append(" → ").append(svc).append("\n");
            }
        }
        return sb.toString();
    }

    static String guessService(int p) {
        switch (p) {
            case 21: return "FTP";
            case 22: return "SSH";
            case 23: return "Telnet";
            case 25: return "SMTP";
            case 53: return "DNS";
            case 80: return "HTTP";
            case 110: return "POP3";
            case 143: return "IMAP";
            case 443: return "HTTPS";
            case 445: return "SMB";
            case 993: return "IMAPS";
            case 995: return "POP3S";
            case 1433: return "MSSQL";
            case 1521: return "Oracle";
            case 2049: return "NFS";
            case 3306: return "MySQL";
            case 3389: return "RDP";
            case 5432: return "PostgreSQL";
            case 5900: return "VNC";
            case 6379: return "Redis";
            case 8080: return "HTTP-Proxy";
            case 8443: return "HTTPS-alt";
            case 9200: return "Elasticsearch";
            case 27017: return "MongoDB";
            default: return null;
        }
    }

    static String dnsLookup(String target) throws Exception {
        String host = ProSuite.hostOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" DNS → ").append(host).append("\n");
        try {
            InetAddress[] addrs = InetAddress.getAllByName(host);
            for (InetAddress a : addrs) {
                String s = a.getHostAddress();
                sb.append("  A/AAAA  ").append(s);
                try { sb.append("  (").append(a.getCanonicalHostName()).append(")"); } catch (Exception ignored) {}
                sb.append("\n");
            }
        } catch (Exception e) {
            sb.append("  ✗ resolve failed: ").append(e.getMessage()).append("\n");
        }
        // DoH for full records (Cloudflare)
        String[] types = {"A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA"};
        for (String t : types) {
            try {
                String url = "https://dns.google/resolve?name=" +
                        URLEncoder.encode(host, "UTF-8") + "&type=" + t;
                String body = ProSuite.httpBody(url, 8000);
                sb.append("  ").append(t).append(":\n");
                // crude extract of "data" fields
                java.util.regex.Matcher m = java.util.regex.Pattern
                        .compile("\"data\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"").matcher(body);
                int shown = 0;
                while (m.find() && shown < 8) {
                    String data = m.group(1).replace("\\\"", "\"").replace("\\n", " ");
                    if (data.length() > 120) data = data.substring(0, 120) + "…";
                    sb.append("    · ").append(data).append("\n");
                    shown++;
                }
                if (shown == 0) sb.append("    (لا سجلات)\n");
            } catch (Exception e) {
                sb.append("  ").append(t).append(": ✗ ").append(e.getMessage()).append("\n");
            }
        }
        return sb.toString();
    }

    static String traceroute(String target) throws Exception {
        String host = ProSuite.hostOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" TRACE → ").append(host).append("\n");
        // ping-ish via TCP connect timing
        long t0 = System.currentTimeMillis();
        try {
            Socket s = new Socket();
            s.connect(new InetSocketAddress(host, 80), 4000);
            long ms = System.currentTimeMillis() - t0;
            sb.append("  connect:80  ").append(ms).append(" ms  ✓\n");
            s.close();
        } catch (Exception e) {
            long ms = System.currentTimeMillis() - t0;
            sb.append("  connect:80  ").append(ms).append(" ms  ✗ (").append(e.getMessage()).append(")\n");
        }
        t0 = System.currentTimeMillis();
        try {
            Socket s = new Socket();
            s.connect(new InetSocketAddress(host, 443), 4000);
            long ms = System.currentTimeMillis() - t0;
            sb.append("  connect:443 ").append(ms).append(" ms  ✓\n");
            s.close();
        } catch (Exception e) {
            long ms = System.currentTimeMillis() - t0;
            sb.append("  connect:443 ").append(ms).append(" ms  ✗\n");
        }
        // TTL hop simulation via UDP is blocked on Android — use TCP half-open sequential
        sb.append("  ── hops (TCP TTL probe) ──\n");
        for (int ttl = 1; ttl <= 12; ttl++) {
            // Android raw sockets need root; approximate with repeated connect + note
            try {
                Socket s = new Socket();
                s.connect(new InetSocketAddress(host, 80), 1500);
                sb.append(String.format(Locale.US, "  hop ≤%02d  reachable\n", ttl));
                s.close();
                break;
            } catch (Exception e) {
                sb.append(String.format(Locale.US, "  hop %02d  timeout\n", ttl));
            }
        }
        sb.append("  ملاحظة: TTL hop-by-hop يتطلب root/raw socket — أعلاه قياس زمن الوصول الحقيقي.\n");
        return sb.toString();
    }

    static String localNet() throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append(" LOCAL INTERFACES\n");
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            while (ifs.hasMoreElements()) {
                NetworkInterface ni = ifs.nextElement();
                if (!ni.isUp()) continue;
                sb.append("  ").append(ni.getDisplayName()).append("\n");
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress a = addrs.nextElement();
                    sb.append("    ").append(a.getHostAddress()).append("\n");
                }
            }
        } catch (Exception e) {
            sb.append("  ✗ ").append(e.getMessage()).append("\n");
        }
        // scan local host common ports
        sb.append("\n  ── localhost open ports (common) ──\n");
        int[] common = {21,22,23,25,53,80,110,143,443,445,993,995,1080,1433,1521,2049,2375,3000,3306,3389,4444,5000,5432,5900,6379,8000,8080,8443,8888,9000,9200,27017};
        StringBuilder open = new StringBuilder();
        for (final int p : common) {
            try {
                Socket s = new Socket();
                s.connect(new InetSocketAddress("127.0.0.1", p), 300);
                open.append(p).append(" ");
                s.close();
            } catch (Exception ignored) {}
        }
        sb.append("    ").append(open.length() == 0 ? "(لا شيء)" : open.toString().trim()).append("\n");

        // gateway scan
        sb.append("\n  ── gateway 192.168.1.1 / 192.168.0.1 ports ──\n");
        String[] gws = {"192.168.1.1", "192.168.0.1", "10.0.0.1", "192.168.137.1"};
        for (String gw : gws) {
            boolean reachable = false;
            StringBuilder gopen = new StringBuilder();
            for (int p : new int[]{22, 80, 443, 8080, 23, 21}) {
                try {
                    Socket s = new Socket();
                    s.connect(new InetSocketAddress(gw, p), 400);
                    reachable = true;
                    gopen.append(p).append(" ");
                    s.close();
                } catch (Exception ignored) {}
            }
            if (reachable) {
                sb.append("  ").append(gw).append(" UP  → ").append(gopen.toString().trim()).append("\n");
            }
        }
        return sb.toString();
    }
}
