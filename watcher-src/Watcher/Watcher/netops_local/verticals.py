"""أقسام الأمن السيبراني الخمسة — قدرات حقيقية، قراءة فقط، بلا استغلال.

1. تحليل البرمجيات الخبيثة   : بصمة الملف على CIRCL hashlookup (NSRL/MISP) + مؤشرات
2. الهندسة العكسية            : تحليل PE/ELF ساكن — رؤوس، أقسام، استيرادات، إنتروبيا، سلاسل
3. استخبارات المصادر المفتوحة : DNS (A/MX/TXT/NS) · RDAP · سجلات الشهادات (crt.sh)
4. الأدلة الجنائية الرقمية    : بصمات + توقيتات + نوع حقيقي + إنتروبيا + بيانات وصفية
5. أمن تطبيقات الويب         : ترويسات الأمان · شهادة TLS · الكوكيز · CORS · مسارات مكشوفة

كل دالة تُعيد dict قابلاً للعرض مع الأدلة الخام، ولا تكتب شيئاً على الهدف ولا تشغّله.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import socket
import ssl
import struct
import urllib.parse
import urllib.request
from collections import Counter

UA = {"User-Agent": "Watcher-NetOps/1.0 (defensive triage)"}
TIMEOUT = 8


def _get(url: str, timeout: int = TIMEOUT) -> tuple[int, bytes, dict]:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read(2_000_000), dict(r.headers)


def _json(url: str):
    _, body, _ = _get(url)
    return json.loads(body.decode("utf-8", "replace"))


# --------------------------------------------------------------- مشترك
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return round(-sum((v / n) * math.log2(v / n) for v in c.values()), 3)


def digests(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "entropy": entropy(data),
    }


MAGIC = [
    (b"MZ", "PE / Windows executable"),
    (b"\x7fELF", "ELF / Linux executable"),
    (b"PK\x03\x04", "ZIP container (docx · xlsx · apk · jar)"),
    (b"%PDF", "PDF document"),
    (b"\xd0\xcf\x11\xe0", "OLE2 (legacy doc/xls)"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"dex\n", "Dalvik dex (Android)"),
    (b"#!", "script with shebang"),
    (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf", "7z archive"),
    (b"\x1f\x8b", "gzip stream"),
]


def file_kind(data: bytes) -> str:
    for sig, name in MAGIC:
        if data.startswith(sig):
            return name
    return "unknown / raw bytes"


STR_RE = re.compile(rb"[\x20-\x7e]{5,}")


def strings(data: bytes, minimum: int = 5, limit: int = 400) -> list[str]:
    found = [m.group(0).decode("ascii", "replace") for m in STR_RE.finditer(data[:8_000_000])
             if len(m.group(0)) >= minimum]
    return found[:limit]


INTERESTING = ("http://", "https://", "cmd.exe", "powershell", "WScript", "CreateProcess",
               "VirtualAlloc", "RegOpenKey", "LoadLibrary", "GetProcAddress", "WinExec",
               "ShellExecute", "socket", "connect", "base64", "/etc/passwd", "chmod",
               "curl ", "wget ", "nc ", "bash -", "eval(", "exec(")


def indicators(s: list[str]) -> list[dict]:
    out = []
    for kw in INTERESTING:
        hits = [x for x in s if kw.lower() in x.lower()][:3]
        if hits:
            out.append({"keyword": kw, "count": len(hits), "examples": hits})
    return out


# --------------------------------------------------------------- 2) PE / ELF
def parse_pe(data: bytes) -> dict:
    if not data.startswith(b"MZ"):
        return {"ok": False, "reason": "ليس ملف PE (لا يبدأ بـ MZ)"}
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return {"ok": False, "reason": "توقيع PE غير موجود"}
        coff = e_lfanew + 4
        machine, nsec, tstamp, _, _, optsize, chars = struct.unpack_from("<HHIIIHH", data, coff)
        opt = coff + 20
        magic = struct.unpack_from("<H", data, opt)[0]
        pe32p = magic == 0x20B
        entry = struct.unpack_from("<I", data, opt + 16)[0]
        image_base = struct.unpack_from("<Q" if pe32p else "<I", data, opt + 24)[0]
        sub = struct.unpack_from("<H", data, opt + (0x46 if not pe32p else 0x46))[0]
        dllchars = struct.unpack_from("<H", data, opt + 0x46 + 2)[0]
        sec_off = opt + optsize
        sections = []
        for i in range(min(nsec, 40)):
            o = sec_off + i * 40
            name = data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
            body = data[rawptr:rawptr + rawsize] if rawptr and rawsize else b""
            sections.append({
                "name": name, "vaddr": hex(vaddr), "vsize": vsize, "raw": rawsize,
                "entropy": entropy(body) if body else 0.0,
                "suspicious": (entropy(body) > 7.2) if body else False,
            })
        machines = {0x14c: "x86 (32-bit)", 0x8664: "x86-64", 0xaa64: "ARM64", 0x1c0: "ARM"}
        return {
            "ok": True,
            "machine": machines.get(machine, hex(machine)),
            "timestamp": tstamp,
            "entry_point": hex(entry),
            "image_base": hex(image_base),
            "subsystem": {2: "GUI", 3: "console", 9: "Windows CE"}.get(sub, sub),
            "dll": bool(dllchars & 0x2000),
            "sections": sections,
            "packed_hint": any(s["suspicious"] for s in sections),
        }
    except Exception as exc:  # رأس تالف أو مبتور
        return {"ok": False, "reason": f"تعذّر تحليل الرأس: {exc}"}


def parse_elf(data: bytes) -> dict:
    if not data.startswith(b"\x7fELF"):
        return {"ok": False, "reason": "ليس ملف ELF"}
    try:
        cls = {1: "32-bit", 2: "64-bit"}.get(data[4], "?")
        endian = {1: "little", 2: "big"}.get(data[5], "?")
        e_type = struct.unpack_from("<H", data, 16)[0]
        types = {1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core"}
        return {"ok": True, "class": cls, "endian": endian,
                "type": types.get(e_type, e_type), "interp_present": b"/lib" in data[:4096]}
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}


def analyse_bytes(data: bytes) -> dict:
    d = digests(data)
    kind = file_kind(data)
    strs = strings(data)
    res = {
        "kind": kind,
        "hashes": d,
        "strings_total": len(strs),
        "strings_sample": strs[:60],
        "indicators": indicators(strs),
        "pe": parse_pe(data) if kind.startswith("PE") else {"ok": False, "reason": "—"},
        "elf": parse_elf(data) if kind.startswith("ELF") else {"ok": False, "reason": "—"},
    }
    return res


# --------------------------------------------------------------- 1) malware
def hash_lookup(sha256: str) -> dict:
    """CIRCL hashlookup: يعرف إن كانت البصمة من ملفات معروفة (NSRL) أو من MISP."""
    sha256 = sha256.strip().lower()
    if not re.fullmatch(r"[a-f0-9]{32,64}", sha256):
        return {"ok": False, "reason": "بصمة غير صالحة (md5 32 أو sha1 40 أو sha256 64 حرفاً)"}
    try:
        d = _json(f"https://hashlookup.circl.lu/lookup/sha256/{sha256}")
        return {"ok": True, "known": True, "data": d}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"ok": True, "known": False,
                    "reason": "غير موجود في قاعدة NSRL — ليست هذه بصمة ملف نظام معروف"}
        return {"ok": False, "reason": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}


# --------------------------------------------------------------- 3) OSINT
def dns_records(domain: str) -> dict:
    import dns.resolver  # dnspython مثبتة مع Watcher
    out = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        try:
            ans = dns.resolver.resolve(domain, rtype, lifetime=6)
            out[rtype] = [r.to_text()[:300] for r in ans]
        except Exception as exc:
            out[rtype] = [f"— ({type(exc).__name__})"]
    return out


def rdap(domain: str) -> dict:
    try:
        d = _json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}")
        events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
        nameservers = [n.get("ldhName") for n in d.get("nameservers", [])]
        entities = []
        for e in d.get("entities", [])[:8]:
            vcard = e.get("vcardArray", [None, []])
            fn = ""
            try:
                fn = next(x[3] for x in vcard[1] if x[0] == "fn")
            except Exception:
                pass
            entities.append({"roles": e.get("roles", []), "name": fn})
        return {"ok": True, "handle": d.get("handle"), "status": d.get("status", []),
                "events": events, "nameservers": nameservers, "entities": entities}
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}


def crtsh(domain: str) -> dict:
    """سجلات الشهادات العامة: أسماء فرعية ظهرت في CT logs."""
    try:
        rows = _json(f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json")
        names = set()
        for r in rows[:400]:
            for n in (r.get("name_value") or "").split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n.endswith(domain):
                    names.add(n)
        return {"ok": True, "count": len(names), "names": sorted(names)[:120],
                "certs": len(rows)}
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}


# --------------------------------------------------------------- 5) web posture
SEC_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options",
               "x-content-type-options", "referrer-policy", "permissions-policy",
               "cross-origin-opener-policy", "cross-origin-resource-policy"]


def tls_info(host: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                return {"ok": True, "version": ss.version(), "cipher": ss.cipher()[0],
                        "subject": dict(x[0] for x in cert.get("subject", [])),
                        "issuer": dict(x[0] for x in cert.get("issuer", [])),
                        "not_after": cert.get("notAfter"), "san": cert.get("subjectAltName", [])[:12]}
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}


def web_posture(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    host = urllib.parse.urlparse(url).hostname or ""
    out = {"url": url, "host": host, "checks": [], "tls": tls_info(host) if url.startswith("https") else {"ok": False, "reason": "http"}}
    try:
        status, body, headers = _get(url)
        lower = {k.lower(): v for k, v in headers.items()}
        out["status"] = status
        out["server"] = lower.get("server", "—")
        out["powered_by"] = lower.get("x-powered-by", "—")
        for h in SEC_HEADERS:
            out["checks"].append({"header": h, "present": h in lower, "value": lower.get(h, "")[:160]})
        cookies = [v for k, v in headers.items() if k.lower() == "set-cookie"]
        out["cookies"] = [{"raw": c[:160],
                           "secure": "secure" in c.lower(),
                           "httponly": "httponly" in c.lower(),
                           "samesite": ("samesite" in c.lower())} for c in cookies[:10]]
        acao = lower.get("access-control-allow-origin")
        out["cors"] = {"allow_origin": acao, "credentials": lower.get("access-control-allow-credentials"),
                       "weak": acao == "*" and lower.get("access-control-allow-credentials") == "true"}
        title = re.search(rb"<title[^>]*>(.*?)</title>", body[:20000], re.S | re.I)
        out["title"] = title.group(1).decode("utf-8", "replace").strip()[:120] if title else ""
    except Exception as exc:
        out["error"] = str(exc)
    try:
        st, body, _ = _get(url.rstrip("/") + "/robots.txt", timeout=6)
        out["robots"] = body.decode("utf-8", "replace")[:1200] if st == 200 else "(لا يوجد)"
    except Exception:
        out["robots"] = "(لا يوجد)"
    return out


def exposed_paths(base: str, paths=None) -> list[dict]:
    """مسارات شائعة يُنسى تقييدها — طلبات GET فقط، بلا أي محاولة استغلال."""
    paths = paths or ["/.git/config", "/.env", "/backup.zip", "/admin/", "/phpinfo.php",
                      "/.well-known/security.txt", "/server-status", "/.DS_Store"]
    out = []
    for p in paths:
        try:
            req = urllib.request.Request(base.rstrip("/") + p, headers=UA, method="GET")
            with urllib.request.urlopen(req, timeout=6) as r:
                out.append({"path": p, "status": r.status, "length": r.headers.get("content-length") or "—",
                            "verdict": "مكشوف" if r.status == 200 else f"HTTP {r.status}"})
        except urllib.error.HTTPError as exc:
            out.append({"path": p, "status": exc.code, "length": "—",
                        "verdict": "محمي" if exc.code in (401, 403, 404) else f"HTTP {exc.code}"})
        except Exception:
            out.append({"path": p, "status": 0, "length": "—", "verdict": "لا استجابة"})
    return out
