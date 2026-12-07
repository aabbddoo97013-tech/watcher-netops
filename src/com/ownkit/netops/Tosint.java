package com.ownkit.netops;

import java.net.URLEncoder;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** OSINT via free public APIs — crt.sh, Shodan InternetDB, ip-api, RDAP, NVD, Wayback. */
final class Tosint {
    private Tosint() {}

    static String subdomains(String target) throws Exception {
        String host = ProSuite.hostOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" CT SUBDOMAINS → ").append(host).append("\n  source: crt.sh\n");
        String url = "https://crt.sh/?q=%25." + URLEncoder.encode(host, "UTF-8") + "&output=json";
        String body = ProSuite.httpBody(url, 20000);
        java.util.LinkedHashSet<String> names = new java.util.LinkedHashSet<String>();
        Matcher m = Pattern.compile("\"name_value\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"").matcher(body);
        while (m.find()) {
            String v = m.group(1).replace("\\n", "\n").replace("\\\"", "\"");
            for (String line : v.split("\n")) {
                line = line.trim().toLowerCase(Locale.US);
                if (line.endsWith("." + host) || line.equals(host)) {
                    if (line.startsWith("*.")) line = line.substring(2);
                    names.add(line);
                }
            }
        }
        if (names.isEmpty()) {
            sb.append("  (لا نتائج — قد يكون النطاق جديد أو crt.sh بطيء)\n");
        } else {
            sb.append("  found: ").append(names.size()).append("\n");
            int i = 0;
            for (String n : names) {
                sb.append("    · ").append(n).append("\n");
                if (++i >= 80) { sb.append("    … truncated\n"); break; }
            }
        }
        return sb.toString();
    }

    static String shodan(String target) throws Exception {
        String host = ProSuite.hostOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" SHODAN InternetDB → ").append(host).append("\n");
        // InternetDB works for IPs; if hostname, resolve first
        String ip = host;
        if (!host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
            try {
                ip = java.net.InetAddress.getByName(host).getHostAddress();
                sb.append("  resolved → ").append(ip).append("\n");
            } catch (Exception e) {
                sb.append("  ✗ cannot resolve to IP for InternetDB\n");
                return sb.toString();
            }
        }
        try {
            String body = ProSuite.httpBody("https://internetdb.shodan.io/" + ip, 10000);
            if (body.contains("404") || body.contains("No information")) {
                sb.append("  no record in InternetDB (غير مفتوح للإنترنت أو غير مفهرس)\n");
            } else {
                sb.append("  ").append(body).append("\n");
                // pretty extract
                String ports = extract(body, "\"ports\":\\s*\\[([^\\]]*)\\]");
                String vulns = extract(body, "\"vulns\":\\s*\\[([^\\]]*)\\]");
                String hostnames = extract(body, "\"hostnames\":\\s*\\[([^\\]]*)\\]");
                String cpes = extract(body, "\"cpes\":\\s*\\[([^\\]]*)\\]");
                if (ports != null) sb.append("  ports: ").append(ports).append("\n");
                if (hostnames != null) sb.append("  hostnames: ").append(hostnames).append("\n");
                if (cpes != null) sb.append("  cpes: ").append(cpes).append("\n");
                if (vulns != null) sb.append("  ⚠ vulns: ").append(vulns).append("\n");
            }
        } catch (Exception e) {
            sb.append("  ✗ ").append(e.getMessage()).append("\n");
        }
        return sb.toString();
    }

    static String extract(String s, String re) {
        Matcher m = Pattern.compile(re).matcher(s);
        return m.find() ? m.group(1).trim() : null;
    }

    static String geoRdap(String target) throws Exception {
        String host = ProSuite.hostOf(target);
        StringBuilder sb = new StringBuilder();
        String ip = host;
        if (!host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
            try {
                ip = java.net.InetAddress.getByName(host).getHostAddress();
            } catch (Exception e) {
                sb.append(" ✗ resolve failed\n");
                return sb.toString();
            }
        }
        sb.append(" GEO + RDAP → ").append(ip).append("\n");
        // ip-api (free, no key, http only for free tier)
        try {
            String body = ProSuite.httpBody("http://ip-api.com/json/" + ip +
                    "?fields=status,message,country,regionName,city,isp,org,as,asname,reverse,mobile,proxy,hosting", 8000);
            sb.append("  ip-api: ").append(body).append("\n");
        } catch (Exception e) {
            sb.append("  ip-api ✗ ").append(e.getMessage()).append("\n");
        }
        // RDAP for domain if not IP
        if (!host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
            try {
                String body = ProSuite.httpBody("https://rdap.org/domain/" + host, 12000);
                String status = extract(body, "\"status\"\\s*:\\s*\\[([^\\]]*)\\]");
                String handle = extract(body, "\"handle\"\\s*:\\s*\"([^\"]*)\"");
                String regDate = null;
                Matcher dm = Pattern.compile("\"eventAction\"\\s*:\\s*\"registration\"[^}]*\"eventDate\"\\s*:\\s*\"([^\"]*)\"").matcher(body);
                if (dm.find()) regDate = dm.group(1);
                sb.append("  RDAP status: ").append(status == null ? "?" : status).append("\n");
                sb.append("  handle: ").append(handle == null ? "?" : handle).append("\n");
                sb.append("  registered: ").append(regDate == null ? "?" : regDate).append("\n");
            } catch (Exception e) {
                sb.append("  RDAP ✗ ").append(e.getMessage()).append("\n");
            }
        }
        return sb.toString();
    }

    static String cve(String target) throws Exception {
        // accept "apache 2.4.49" or "CVE-2021-44228" or "openssl 1.1.1"
        String q = target.trim();
        StringBuilder sb = new StringBuilder();
        sb.append(" NVD CVE → ").append(q).append("\n");
        String url;
        if (q.toUpperCase(Locale.US).startsWith("CVE-")) {
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" +
                    URLEncoder.encode(q.toUpperCase(Locale.US), "UTF-8");
        } else {
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=" +
                    URLEncoder.encode(q, "UTF-8") + "&resultsPerPage=8";
        }
        String body = ProSuite.httpBody(url, 25000);
        // extract ids + descriptions (English)
        Matcher idM = Pattern.compile("\"id\"\\s*:\\s*\"(CVE-\\d{4}-\\d+)\"").matcher(body);
        Matcher descM = Pattern.compile("\"value\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"\\s*,\\s*\"lang\"\\s*:\\s*\"en\"").matcher(body);
        int count = 0;
        while (idM.find() && count < 10) {
            String id = idM.group(1);
            String desc = descM.find() ? descM.group(1).replace("\\\"", "\"") : "";
            if (desc.length() > 220) desc = desc.substring(0, 220) + "…";
            sb.append("  ").append(id).append("\n    ").append(desc).append("\n");
            count++;
        }
        if (count == 0) {
            // fallback totalResults
            String tot = extract(body, "\"totalResults\"\\s*:\\s*(\\d+)");
            sb.append("  totalResults=").append(tot == null ? "?" : tot).append(" — لا تفاصيل مستخرجة (قد يكون rate-limit)\n");
        }
        return sb.toString();
    }

    static String wayback(String target) throws Exception {
        String host = ProSuite.hostOf(target);
        StringBuilder sb = new StringBuilder();
        sb.append(" WAYBACK → ").append(host).append("\n");
        String url = "http://web.archive.org/cdx/search/cdx?url=" +
                URLEncoder.encode(host + "/*", "UTF-8") +
                "&output=text&fl=original,statuscode,mimetype&collapse=urlkey&limit=40";
        String body = ProSuite.httpBody(url, 20000);
        if (body.trim().isEmpty()) {
            sb.append("  (لا أرشيف)\n");
        } else {
            String[] lines = body.split("\n");
            sb.append("  samples: ").append(Math.min(lines.length, 40)).append("\n");
            for (int i = 0; i < lines.length && i < 40; i++) {
                sb.append("    ").append(lines[i].trim()).append("\n");
            }
        }
        return sb.toString();
    }

    static String email(String target) throws Exception {
        String email = target.trim();
        StringBuilder sb = new StringBuilder();
        sb.append(" EMAIL OSINT → ").append(email).append("\n");
        boolean valid = email.matches("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
        sb.append("  format valid: ").append(valid ? "✓" : "✗").append("\n");
        if (!valid) return sb.toString();
        String domain = email.substring(email.lastIndexOf('@') + 1).toLowerCase(Locale.US);
        String local = email.substring(0, email.lastIndexOf('@'));
        sb.append("  domain: ").append(domain).append("\n");
        sb.append("  local-part: ").append(local).append("  (len=").append(local.length()).append(")\n");
        // MX via DoH
        try {
            String body = ProSuite.httpBody("https://dns.google/resolve?name=" +
                    URLEncoder.encode(domain, "UTF-8") + "&type=MX", 8000);
            Matcher m = Pattern.compile("\"data\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"").matcher(body);
            boolean any = false;
            while (m.find()) {
                sb.append("  MX: ").append(m.group(1)).append("\n");
                any = true;
            }
            if (!any) sb.append("  MX: (لا يوجد — قد لا يستقبل بريد)\n");
        } catch (Exception e) {
            sb.append("  MX ✗\n");
        }
        // disposable domains (common list)
        String[] disposable = {"mailinator.com","guerrillamail.com","10minutemail.com","tempmail.com",
                "yopmail.com","trashmail.com","sharklasers.com","getnada.com","temp-mail.org"};
        for (String d : disposable) {
            if (domain.equals(d)) { sb.append("  ⚠ disposable provider\n"); break; }
        }
        // gravatar hash hint
        try {
            String hash = ProSuite.md5s(local.toLowerCase(Locale.US));
            sb.append("  gravatar md5: ").append(hash).append("\n");
            sb.append("  → https://www.gravatar.com/").append(hash).append(".jpg\n");
        } catch (Exception ignored) {}
        sb.append("  breach hint: جرّب k-anonymity HIBP عبر أداة (Pwned Password) للكلمة،\n");
        sb.append("  أو https://haveibeenpwned.com/account/<email> يدوياً.\n");
        return sb.toString();
    }

    static String username(String target) throws Exception {
        String u = target.trim().replace("@", "");
        StringBuilder sb = new StringBuilder();
        sb.append(" USERNAME OSINT → @").append(u).append("\n");
        String[][] sites = {
            {"GitHub", "https://github.com/" + u},
            {"GitLab", "https://gitlab.com/" + u},
            {"Reddit", "https://www.reddit.com/user/" + u},
            {"Twitter/X", "https://x.com/" + u},
            {"Instagram", "https://www.instagram.com/" + u},
            {"TikTok", "https://www.tiktok.com/@" + u},
            {"Pinterest", "https://www.pinterest.com/" + u + "/"},
            {"Medium", "https://medium.com/@" + u},
            {"Keybase", "https://keybase.io/" + u},
            {"HackerOne", "https://hackerone.com/" + u},
            {"TryHackMe", "https://tryhackme.com/p/" + u},
            {"Patreon", "https://www.patreon.com/" + u},
            {"Linktree", "https://linktr.ee/" + u},
            {"About.me", "https://about.me/" + u},
        };
        for (String[] s : sites) {
            try {
                int code = ProSuite.httpCode(s[1], 6000);
                String mark = (code >= 200 && code < 400) ? "✓ FOUND" :
                        (code == 404 || code == 410) ? "· 404" :
                        (code == 403 || code == 429) ? "? " + code : "· " + code;
                sb.append(String.format(Locale.US, "  %-12s %s  %s\n", s[0], mark, s[1]));
            } catch (Exception e) {
                sb.append(String.format(Locale.US, "  %-12s ✗ err\n", s[0]));
            }
        }
        return sb.toString();
    }

    static String phone(String target) throws Exception {
        String p = target.trim().replaceAll("[^0-9+]", "");
        StringBuilder sb = new StringBuilder();
        sb.append(" PHONE OSINT → ").append(p).append("\n");
        if (p.isEmpty()) { sb.append("  رقم فارغ\n"); return sb.toString(); }
        sb.append("  digits: ").append(p.replaceAll("\\D", "")).append("\n");
        sb.append("  length: ").append(p.length()).append("\n");
        if (p.startsWith("+213")) {
            sb.append("  country: 🇩🇿 Algeria (213)\n");
            String rest = p.substring(4);
            if (rest.length() >= 9) {
                sb.append("  operator hint: ");
                String n = rest;
                if (n.startsWith("5") || n.startsWith("6") || n.startsWith("7")) sb.append(" Mobilis / Djezzy / Ooredoo zone mobile\n");
                else sb.append(" fixed or other\n");
                sb.append("  national format: 0" + rest + "\n");
            }
        } else if (p.startsWith("+1")) sb.append("  country: 🇺🇸 USA/Canada (1)\n");
        else if (p.startsWith("+44")) sb.append("  country: 🇬🇧 UK (44)\n");
        else if (p.startsWith("+33")) sb.append("  country: 🇫🇷 France (33)\n");
        else if (p.startsWith("+20")) sb.append("  country: 🇪🇬 Egypt (20)\n");
        else if (p.startsWith("+212")) sb.append("  country: 🇲🇦 Morocco (212)\n");
        else if (p.startsWith("+216")) sb.append("  country: 🇹🇳 Tunisia (216)\n");
        else if (p.startsWith("+966")) sb.append("  country: 🇸🇦 Saudi (966)\n");
        else if (p.startsWith("+971")) sb.append("  country: 🇦🇪 UAE (971)\n");
        else if (p.startsWith("+90")) sb.append("  country: 🇹🇷 Turkey (90)\n");
        else sb.append("  country: غير معروف (أضف +CC)\n");
        sb.append("  hint: Truecaller / WhatsApp / Telegram lookup يدوي للتحقّق.\n");
        return sb.toString();
    }

    static String dork(String target) throws Exception {
        String q = target.trim();
        StringBuilder sb = new StringBuilder();
        sb.append(" DORK / SEARCH HELPER → ").append(q).append("\n\n");
        sb.append("  Google:\n");
        sb.append("    site:").append(q).append(" ext:php | ext:asp | ext:jsp\n");
        sb.append("    site:").append(q).append(" inurl:admin | inurl:login | inurl:backup\n");
        sb.append("    site:").append(q).append(" filetype:sql | filetype:env | filetype:log\n");
        sb.append("    site:").append(q).append(" \"index of\" \"parent directory\"\n\n");
        sb.append("  GitHub:\n");
        sb.append("    ").append(q).append(" password\n");
        sb.append("    ").append(q).append(" api_key OR secret\n");
        sb.append("    filename:.env ").append(q).append("\n\n");
        sb.append("  Shodan:\n");
        sb.append("    hostname:").append(q).append("\n");
        sb.append("    ssl.cert.subject.cn:\"").append(q).append("\"\n\n");
        sb.append("  Censys:\n");
        sb.append("    services.tls.certificates.leaf_data.subject.common_name:").append(q).append("\n\n");
        sb.append("  فتح مباشر:\n");
        sb.append("    https://www.google.com/search?q=site%3A").append(q).append("\n");
        sb.append("    https://github.com/search?q=").append(URLEncoder.encode(q, "UTF-8")) .append("&type=code\n");
        sb.append("    https://www.shodan.io/search?query=hostname%3A").append(q).append("\n");
        return sb.toString();
    }
}
