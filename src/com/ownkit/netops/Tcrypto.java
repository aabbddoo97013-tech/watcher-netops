package com.ownkit.netops;

import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import android.util.Base64;

/** Hash / codec / password / AES-HMAC-JWT — pure on-device crypto, real digests. */
final class Tcrypto {
    private Tcrypto() {}

    // embedded small wordlist for real weak-hash cracks
    static final String[] WORDS = {
        "password","123456","123456789","12345678","12345","qwerty","abc123",
        "letmein","monkey","dragon","111111","baseball","iloveyou","trustno1",
        "sunshine","master","welcome","shadow","ashley","football","jesus",
        "michael","ninja","mustang","password1","admin","root","toor","guest",
        "test","demo","login","pass","changeme","secret","default","passw0rd",
        "p@ssw0rd","admin123","root123","guest123","test123","demo123",
        "1234","1234567","1234567890","000000","654321","1q2w3e4r","qazwsx",
        "welcome1","Password","Password1","Admin","Root","Test","Demo",
        "netops","watcher","hacker","security","cyber","kali","linux",
        "ubuntu","windows","server","database","manager","system",
        "administrator","superuser","supervisor","operator","support",
        "summer","winter","spring","autumn","january","february","march",
        "alice","bob","charlie","david","eva","frank","george",
        "internet","website","company","corporate","office","work",
        "love","sex","god","heaven","hell","dragon1","master1",
        "football1","baseball1","princess","starwars","pokemon","minecraft",
        "sunshine1","shadow1","michael1","jordan","harley","ranger",
        "buster","thomas","tigger","robert","soccer","batman",
        "andrew","charlie1","joshua","hunter","fuckyou","asshole",
        "daniel","whatever","jessica","pepper","ginger","hammer",
        "silver","orange","banana","chocolate","cookie","coffee",
        "purple","yellow","green1","blue123","red123","black",
        "white","summer2024","winter2024","summer2023","welcome2",
        "abc","abcd","abcdef","abcdefg","aaaaaa","qwerty123",
        "1qaz2wsx","zaq12wsx","qwe123","asd123","zxc123",
        "pass123","pass1234","hello","hello123","world",
        "letmein1","trustno1","dragon123","monkey123","login123",
        "starwars1","superman","batman1","pokemon1","naruto",
        "samsung","iphone","android","google","facebook","youtube",
        "linkedin","twitter","instagram","whatsapp","telegram",
        "algeria","algiers","oran","constantine","tlemcen","annaba",
        "kabyle","amazigh","bismillah","inshallah","assalam",
        "mohamed","mehdi","yacine","amine","karim","sarah","lina",
        "rootroot","adminadmin","passpass","testtest","guestguest",
        "changeme123","default123","secret123","shadow123",
        "letmein123","welcome123","master123","dragon123",
        "football123","baseball123","iloveyou123","sunshine123",
        "qwerty1","asdfgh","zxcvbn","poiuyt","lkjhgf",
        "123qwe","qweasd","asdzxc","qazxsw","wsxedc",
        "pass@word","P@ssword","P@ssw0rd","Admin@123","Root@123",
        "Winter2024","Summer2024","Spring2024","Autumn2024",
        "Company123","Corporate123","Manager123","System123",
        "Database123","Server123","Network123","Security123",
        "Watcher123","Netops123","Kali123","Linux123",
        "1111","2222","3333","4444","5555","6666","7777","8888","9999",
        "1122","1212","1313","1233","1244","1255",
        "q1w2e3r4","a1s2d3f4","z1x2c3v4",
        "password123","password1234","password!","passw0rd!",
        "admin@123","root@123","test@123","user@123",
        "letmein!","welcome!","secret!","shadow!",
        "iloveyou!","trustno1!","master!","dragon!",
        "abcd1234","abcdef123","abc12345","ab123456",
        "1234abcd","12345abc","123abcde","12abcd34",
        "pass12345","test12345","user12345","admin12345",
        "root12345","guest12345","demo12345","login12345",
        "welcome1234","letmein1234","master1234","dragon1234",
        "monkey1234","shadow1234","sunshine1234","football1234"
    };

    static String hashTool(String target) throws Exception {
        String t = target.trim();
        StringBuilder sb = new StringBuilder();
        sb.append(" HASH TOOL → ").append(t.length() > 60 ? t.substring(0, 60) + "…" : t).append("\n");
        boolean looksHash = t.matches("[0-9a-fA-F]{32,128}") && t.length() % 2 == 0;
        if (looksHash) {
            sb.append("  length: ").append(t.length()).append(" hex chars\n");
            sb.append("  identify:\n");
            sb.append(ident(t)).append("\n");
            // try crack if md5/sha1/sha256
            String lower = t.toLowerCase(Locale.US);
            if (t.length() == 32) {
                String hit = crack(lower, "MD5");
                sb.append("  crack MD5: ").append(hit == null ? "لا يطابق wordlist" : "★ " + hit).append("\n");
            } else if (t.length() == 40) {
                String hit = crack(lower, "SHA1");
                sb.append("  crack SHA1: ").append(hit == null ? "لا يطابق wordlist" : "★ " + hit).append("\n");
            } else if (t.length() == 64) {
                String hit = crack(lower, "SHA256");
                sb.append("  crack SHA256: ").append(hit == null ? "لا يطابق wordlist" : "★ " + hit).append("\n");
            }
        }
        // always also hash as text
        sb.append("\n  digests of input:\n");
        sb.append("  MD5    ").append(md5(t)).append("\n");
        sb.append("  SHA1   ").append(sha1(t)).append("\n");
        sb.append("  SHA256 ").append(sha256(t)).append("\n");
        sb.append("  SHA512 ").append(sha512(t)).append("\n");
        return sb.toString();
    }

    static String ident(String h) {
        int len = h.length();
        boolean hex = h.matches("[0-9a-fA-F]+");
        if (!hex) return "    ليس hex — قد يكون base64 أو نص";
        switch (len) {
            case 32: return "    → MD5  (john: raw-md5, hashcat: -m 0)";
            case 40: return "    → SHA1  (john: raw-sha1, hashcat: -m 100)";
            case 56: return "    → SHA3-224 / Blake2s-160";
            case 64: return "    → SHA256 / SHA3-256 / Blake2-256  (-m 1400)";
            case 96: return "    → SHA384 / SHA3-384  (-m 1700)";
            case 128: return "    → SHA512 / SHA3-512  (-m 1700)";
            case 16: return "    → CRC32 / half-MD5 / MySQL4.1+ PASSWORD";
            case 24: return "    → RIPEMD-128 / MySQL old PASSWORD";
            case 48: return "    → RIPEMD-160 / SHA224";
            default: return "    → طول غير شائع (" + len + ")";
        }
    }

    static String crack(String hash, String algo) throws Exception {
        MessageDigest md = MessageDigest.getInstance(algo);
        for (String w : WORDS) {
            md.reset();
            String[] variants = {
                w, w.toUpperCase(Locale.US),
                w.substring(0, 1).toUpperCase(Locale.US) + w.substring(1),
                w + "1", w + "123", w + "!", w + "@123",
                w + "2024", w + "2023"
            };
            for (String v : variants) {
                byte[] d = md.digest(v.getBytes("UTF-8"));
                if (hex(d).equals(hash)) return v;
                // salted variants not tried (unknown salt)
            }
        }
        // also numeric passwords
        for (int i = 0; i < 10000; i++) {
            String n = String.valueOf(i);
            md.reset();
            if (hex(md.digest(n.getBytes("UTF-8"))).equals(hash)) return n;
            String n4 = String.format(Locale.US, "%04d", i);
            md.reset();
            if (hex(md.digest(n4.getBytes("UTF-8"))).equals(hash)) return n4;
        }
        return null;
    }

    static String hashCalc(String target) throws Exception {
        String t = target;
        // support "hex:<data>" or raw
        StringBuilder sb = new StringBuilder();
        sb.append(" HASH CALCULATOR\n");
        byte[] data = t.getBytes("UTF-8");
        sb.append("  input bytes: ").append(data.length).append("\n");
        sb.append("  MD5     ").append(hex(MessageDigest.getInstance("MD5").digest(data))).append("\n");
        sb.append("  SHA1    ").append(hex(MessageDigest.getInstance("SHA-1").digest(data))).append("\n");
        sb.append("  SHA256  ").append(hex(MessageDigest.getInstance("SHA-256").digest(data))).append("\n");
        sb.append("  SHA384  ").append(hex(MessageDigest.getInstance("SHA-384").digest(data))).append("\n");
        sb.append("  SHA512  ").append(hex(MessageDigest.getInstance("SHA-512").digest(data))).append("\n");
        try { sb.append("  SHA3-256 ").append(hex(MessageDigest.getInstance("SHA3-256").digest(data))).append("\n"); }
        catch (Exception e) { sb.append("  SHA3-256  (غير مدعوم على هذا الجهاز)\n"); }
        // CRC32
        java.util.zip.CRC32 crc = new java.util.zip.CRC32();
        crc.update(data);
        sb.append(String.format(Locale.US, "  CRC32    %08x\n", crc.getValue()));
        // HMAC-SHA256 with key "secret"
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec("secret".getBytes("UTF-8"), "HmacSHA256"));
            sb.append("  HMAC-SHA256(key=secret) ").append(hex(mac.doFinal(data))).append("\n");
        } catch (Exception ignored) {}
        return sb.toString();
    }

    static String hashCrack(String target) throws Exception {
        String t = target.trim().toLowerCase(Locale.US);
        StringBuilder sb = new StringBuilder();
        sb.append(" HASH CRACK (embedded wordlist + rules)\n");
        sb.append("  target: ").append(t).append("\n");
        sb.append("  wordlist size: ").append(WORDS.length).append(" base × rules\n");
        String algo, label;
        if (t.length() == 32 && t.matches("[0-9a-f]+")) { algo = "MD5"; label = "MD5"; }
        else if (t.length() == 40 && t.matches("[0-9a-f]+")) { algo = "SHA-1"; label = "SHA1"; }
        else if (t.length() == 64 && t.matches("[0-9a-f]+")) { algo = "SHA-256"; label = "SHA256"; }
        else {
            sb.append("  ✗ أدخل MD5(32) / SHA1(40) / SHA256(64) hex\n");
            return sb.toString();
        }
        long t0 = System.currentTimeMillis();
        String hit = crack(t, algo);
        long ms = System.currentTimeMillis() - t0;
        sb.append("  tried in ").append(ms).append(" ms\n");
        if (hit != null) {
            sb.append("  ★ CRACKED: ").append(hit).append("\n");
            sb.append("  john: --format=raw-").append(label.toLowerCase(Locale.US)).append(" hash.txt\n");
            sb.append("  hashcat: ").append(hashcatMode(label)).append(" hash.txt wordlist.txt\n");
        } else {
            sb.append("  ✗ not found in embedded list\n");
            sb.append("  → استخدم Hashcat مع rockyou:\n");
            sb.append("    hashcat -m ").append(hashcatMode(label).replace("-m ", ""))
                  .append(" hash.txt /usr/share/wordlists/rockyou.txt\n");
        }
        return sb.toString();
    }

    static String hashcatMode(String label) {
        if ("MD5".equals(label)) return "0";
        if ("SHA1".equals(label)) return "100";
        if ("SHA256".equals(label)) return "1400";
        return "?";
    }

    static String password(String target) throws Exception {
        StringBuilder sb = new StringBuilder();
        if (target == null || target.trim().isEmpty()) {
            // generate
            SecureRandom r = new SecureRandom();
            String[] pools = {
                "abcdefghijkmnopqrstuvwxyz",
                "ABCDEFGHJKLMNPQRSTUVWXYZ",
                "23456789",
                "!@#$%^&*-_=+"
            };
            StringBuilder pw = new StringBuilder();
            for (int i = 0; i < 20; i++) {
                String pool = pools[i % pools.length];
                pw.append(pool.charAt(r.nextInt(pool.length())));
            }
            String p = pw.toString();
            sb.append(" PASSWORD GENERATOR\n");
            sb.append("  ").append(p).append("\n");
            sb.append("  entropy ≈ ").append((int) (Math.log(80) * 20 / Math.log(2))).append(" bits\n");
            sb.append("  strength: ★★★★★ (20 mixed)\n");
        } else {
            String p = target;
            sb.append(" PASSWORD STRENGTH\n");
            sb.append("  ").append(p).append("\n");
            int classes = 0;
            if (p.matches(".*[a-z].*")) classes++;
            if (p.matches(".*[A-Z].*")) classes++;
            if (p.matches(".*[0-9].*")) classes++;
            if (p.matches(".*[^a-zA-Z0-9].*")) classes++;
            double pool = 26;
            if (classes >= 2) pool = 52;
            if (classes >= 3) pool = 62;
            if (classes >= 4) pool = 80;
            int bits = (int) (Math.log(pool) * p.length() / Math.log(2));
            sb.append("  length: ").append(p.length()).append("  classes: ").append(classes).append("/4\n");
            sb.append("  entropy ≈ ").append(bits).append(" bits\n");
            String stars;
            if (bits < 28) stars = "★☆☆☆☆ ضعيف جداً";
            else if (bits < 40) stars = "★★☆☆☆ ضعيف";
            else if (bits < 60) stars = "★★★☆☆ متوسط";
            else if (bits < 80) stars = "★★★★☆ قوي";
            else stars = "★★★★★ ممتاز";
            sb.append("  strength: ").append(stars).append("\n");
            // check embedded wordlist
            for (String w : WORDS) {
                if (w.equalsIgnoreCase(p)) {
                    sb.append("  ⚠ موجود في قوائم التسريب الشائعة!\n");
                    break;
                }
            }
            // check common patterns
            if (p.matches(".*(123|abc|qwer|asdf|password|admin|root).*"))
                sb.append("  ⚠ نمط شائع داخل كلمة المرور\n");
            if (p.length() < 8) sb.append("  ⚠ أقل من 8 أحرف\n");
        }
        return sb.toString();
    }

    static String codec(String target) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append(" CODEC → ").append(target).append("\n");
        // Base64 encode
        try {
            String b64 = Base64.encodeToString(target.getBytes("UTF-8"), Base64.NO_WRAP);
            sb.append("  B64 enc: ").append(b64).append("\n");
        } catch (Exception ignored) {}
        // Base64 decode (if looks like b64)
        try {
            byte[] dec = Base64.decode(target, Base64.DEFAULT);
            String s = new String(dec, "UTF-8");
            if (s.matches("^[\\x20-x7E\\n\\r\\t]*$") && s.length() > 0)
                sb.append("  B64 dec: ").append(s).append("\n");
        } catch (Exception ignored) {}
        // URL encode/decode
        try {
            sb.append("  URL enc: ").append(java.net.URLEncoder.encode(target, "UTF-8")).append("\n");
        } catch (Exception ignored) {}
        try {
            String u = java.net.URLDecoder.decode(target, "UTF-8");
            if (!u.equals(target)) sb.append("  URL dec: ").append(u).append("\n");
        } catch (Exception ignored) {}
        // HEX encode
        StringBuilder hx = new StringBuilder();
        for (byte b : target.getBytes("UTF-8")) hx.append(String.format(Locale.US, "%02x", b));
        sb.append("  HEX enc: ").append(hx).append("\n");
        // HEX decode
        if (target.matches("(?i)[0-9a-f]+") && target.length() % 2 == 0) {
            try {
                byte[] arr = new byte[target.length() / 2];
                for (int i = 0; i < arr.length; i++) {
                    arr[i] = (byte) Integer.parseInt(target.substring(i * 2, i * 2 + 2), 16);
                }
                sb.append("  HEX dec: ").append(new String(arr, "UTF-8")).append("\n");
            } catch (Exception ignored) {}
        }
        // ROT13
        StringBuilder rot = new StringBuilder();
        for (char ch : target.toCharArray()) {
            if (ch >= 'a' && ch <= 'z') rot.append((char) ('a' + (ch - 'a' + 13) % 26));
            else if (ch >= 'A' && ch <= 'Z') rot.append((char) ('A' + (ch - 'A' + 13) % 26));
            else rot.append(ch);
        }
        sb.append("  ROT13:   ").append(rot).append("\n");
        // HTML entities minimal
        String html = target.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
        sb.append("  HTML:    ").append(html).append("\n");
        // Binary
        StringBuilder bin = new StringBuilder();
        for (byte b : target.getBytes("UTF-8")) {
            bin.append(String.format(Locale.US, "%8s", Integer.toBinaryString(b & 0xff)).replace(' ', '0'));
        }
        if (bin.length() <= 128) sb.append("  BINARY:  ").append(bin).append("\n");
        return sb.toString();
    }

    static String aesTool(String target) throws Exception {
        // format: encrypt|decrypt|jwt|hmac  — default: demo encrypt + jwt if token
        StringBuilder sb = new StringBuilder();
        String t = target.trim();
        if (t.startsWith("eyJ")) {
            sb.append(" JWT DECODE\n");
            String[] parts = t.split("\\.");
            if (parts.length >= 2) {
                sb.append("  header: ").append(b64d(parts[0])).append("\n");
                sb.append("  payload: ").append(b64d(parts[1])).append("\n");
                if (parts.length >= 3) sb.append("  sig: ").append(parts[2]).append("\n");
                sb.append("  ⚠ verify signature server-side — decode ≠ trust\n");
            }
            return sb.toString();
        }
        sb.append(" AES / HMAC / JWT TOOLKIT\n");
        // AES-128-ECB demo with key "NetOpsWatchKey!" derived
        try {
            byte[] key = "NetOpsWatchKey!".getBytes("UTF-8"); // 16 bytes
            SecretKeySpec ks = new SecretKeySpec(key, "AES");
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.ENCRYPT_MODE, ks);
            byte[] enc = c.doFinal(t.getBytes("UTF-8"));
            String b64 = Base64.encodeToString(enc, Base64.NO_WRAP);
            sb.append("  AES-128-ECB (key=NetOpsWatchKey!):\n    ").append(b64).append("\n");
            c.init(Cipher.DECRYPT_MODE, ks);
            byte[] dec = c.doFinal(Base64.decode(b64, Base64.NO_WRAP));
            sb.append("  decrypt roundtrip: ").append(new String(dec, "UTF-8")).append("\n");
        } catch (Exception e) {
            sb.append("  AES ✗ ").append(e.getMessage()).append("\n");
        }
        // AES-CBC with random IV
        try {
            byte[] key = "NetOpsWatchKey!".getBytes("UTF-8");
            byte[] iv = new byte[16];
            new SecureRandom().nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            byte[] enc = c.doFinal(t.getBytes("UTF-8"));
            sb.append("  AES-128-CBC iv+b64:\n    ")
              .append(Base64.encodeToString(iv, Base64.NO_WRAP)).append(":")
              .append(Base64.encodeToString(enc, Base64.NO_WRAP)).append("\n");
        } catch (Exception ignored) {}
        // HMAC-SHA256
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec("NetOpsHMAC".getBytes("UTF-8"), "HmacSHA256"));
            sb.append("  HMAC-SHA256(key=NetOpsHMAC): ").append(hex(mac.doFinal(t.getBytes("UTF-8")))).append("\n");
        } catch (Exception ignored) {}
        // sample JWT structure
        sb.append("  ── JWT structure ──\n");
        sb.append("    header.payload.signature  (base64url)\n");
        sb.append("    غيّر payload فقط للتجربة — التوقيع يتحقق الخادم\n");
        return sb.toString();
    }

    static String b64d(String s) {
        try {
            String p = s.replace('-', '+').replace('_', '/');
            while (p.length() % 4 != 0) p += "=";
            return new String(Base64.decode(p, Base64.DEFAULT), "UTF-8");
        } catch (Exception e) { return "?"; }
    }

    static String hibp(String target) throws Exception {
        String pw = target;
        StringBuilder sb = new StringBuilder();
        sb.append(" HIBP PWNED PASSWORD (k-anonymity)\n");
        if (pw.length() < 3) { sb.append("  أدخل كلمة مرور ≥3 أحرف\n"); return sb.toString(); }
        String hash = sha1(pw).toUpperCase(Locale.US);
        String prefix = hash.substring(0, 5);
        String suffix = hash.substring(5);
        sb.append("  SHA1: ").append(hash).append("\n");
        sb.append("  range query: ").append(prefix).append("…\n");
        try {
            String body = ProSuite.httpBody(
                    "https://api.pwnedpasswords.com/range/" + prefix, 12000);
            int count = 0;
            Matcher m = Pattern.compile(suffix + ":([0-9]+)", Pattern.CASE_INSENSITIVE).matcher(body);
            if (m.find()) {
                count = Integer.parseInt(m.group(1));
            }
            if (count > 0) {
                sb.append("  ⚠ PWNED ").append(count).append(" times in breaches!\n");
                sb.append("  → غيّرها فوراً\n");
            } else {
                sb.append("  ✓ not found in HIBP password corpus\n");
                sb.append("  (غير معناها آمنة 100% — فقط غير مسجّلة هناك)\n");
            }
        } catch (Exception e) {
            sb.append("  ✗ API error: ").append(e.getMessage()).append("\n");
        }
        return sb.toString();
    }

    // digest helpers
    static String md5(String s) throws Exception {
        return hex(MessageDigest.getInstance("MD5").digest(s.getBytes("UTF-8")));
    }
    static String sha1(String s) throws Exception {
        return hex(MessageDigest.getInstance("SHA-1").digest(s.getBytes("UTF-8")));
    }
    static String sha256(String s) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(s.getBytes("UTF-8")));
    }
    static String sha512(String s) throws Exception {
        return hex(MessageDigest.getInstance("SHA-512").digest(s.getBytes("UTF-8")));
    }
    static String hex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format(Locale.US, "%02x", b));
        return sb.toString();
    }
}
