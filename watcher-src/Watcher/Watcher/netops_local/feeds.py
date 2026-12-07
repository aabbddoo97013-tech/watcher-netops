"""Threat-intelligence feeds, the same public sources the open-source Watcher
platform (thalesgroup-cert/Watcher) is built on.

Everything here is published data: CISA's Known Exploited Vulnerabilities
catalogue, FIRST EPSS scores, and the CERT advisory feeds. Nothing is scraped
from a private source and nothing is guessed.
"""

import gzip
import io
import json
import os
import re
import time
import urllib.error
import urllib.request

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

CERT_FEEDS = {
    "CERT-EU": "https://www.cert.europa.eu/publications/cyber-brief/feed/rss_en",
    "CERT-FR": "https://www.cert.ssi.gouv.fr/feed/",
    "CISA": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
}

CACHE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
DAY = 86400


def _get(url, timeout=25, retries=2):
    req = urllib.request.Request(url, headers={
        "User-Agent": "Watcher-NetOps/1.0 (+local lab deployment)",
        "Accept": "application/json, application/xml, text/xml, */*",
    })
    last = None
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                if r.headers.get("Content-Encoding") == "gzip":
                    raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read()
                return raw.decode("utf-8", "replace")
        except Exception as exc:                      # noqa: BLE001 - network is hostile
            last = exc
            time.sleep(1 + attempt)
    raise last


def _cache_path(name):
    os.makedirs(CACHE_DIR, exist_ok=True)
    return os.path.join(CACHE_DIR, name)


def _cache_fresh(path, max_age=DAY):
    return os.path.exists(path) and (time.time() - os.path.getmtime(path)) < max_age


# --------------------------------------------------------------------- KEV

def load_kev(force=False):
    """Returns (vulnerabilities, meta). Cached for a day on disk."""
    path = _cache_path("kev.json")
    if not force and _cache_fresh(path):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            return data["vulnerabilities"], data["meta"]
        except Exception:                              # noqa: BLE001 - rebuild cache
            pass
    body = _get(KEV_URL, timeout=40)
    data = json.loads(body)
    vulns = data.get("vulnerabilities", [])
    meta = {
        "count": data.get("count", len(vulns)),
        "catalogVersion": data.get("catalogVersion", ""),
        "dateReleased": data.get("dateReleased", ""),
        "fetched": time.strftime("%Y-%m-%d %H:%M"),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"vulnerabilities": vulns, "meta": meta}, fh)
    return vulns, meta


def kev_cached_only():
    path = _cache_path("kev.json")
    if not os.path.exists(path):
        return [], {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data["vulnerabilities"], data["meta"]
    except Exception:                                  # noqa: BLE001
        return [], {}


# -------------------------------------------------------------------- EPSS

def epss(cves):
    """EPSS probability for a list of CVEs. Returns {cve: {epss, percentile}}."""
    out = {}
    cves = [c for c in cves if c][:100]
    for i in range(0, len(cves), 100):
        chunk = cves[i:i + 100]
        try:
            body = _get(f"{EPSS_URL}?cve={','.join(chunk)}", timeout=20)
            for row in json.loads(body).get("data", []):
                out[row["cve"]] = {
                    "epss": float(row.get("epss", 0)),
                    "percentile": float(row.get("percentile", 0)),
                    "date": row.get("date", ""),
                }
        except Exception:                              # noqa: BLE001
            continue
    return out


# --------------------------------------------------------------------- CERT

def cert_news(limit=40):
    items = []
    for source, url in CERT_FEEDS.items():
        try:
            body = _get(url, timeout=18)
        except Exception:                              # noqa: BLE001
            continue
        for chunk in body.split("<item")[1:]:
            title = _tag(chunk, "title")
            date = _tag(chunk, "pubDate") or _tag(chunk, "dc:date")
            link = _tag(chunk, "link")
            if title:
                items.append({
                    "source": source,
                    "title": _clean(title),
                    "date": _clean(date or ""),
                    "link": _clean(link or ""),
                })
    items.sort(key=lambda x: x["date"], reverse=True)
    return items[:limit]


def _tag(xml, name):
    m = re.search(rf"<{name}[^>]*>(.*?)</{name}>", xml, re.S)
    if not m:
        return None
    return m.group(1)


def _clean(text):
    if not text:
        return ""
    text = text.replace("<![CDATA[", "").replace("]]>", "")
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\s+", " ", text).strip()


# ----------------------------------------------------------------- matching

_STOP = {"the", "and", "inc", "ltd", "corp", "corporation", "technologies",
         "technology", "systems", "system", "software", "company", "group",
         "networks", "network", "solutions", "international"}


def _norm(text):
    if not text:
        return ""
    text = text.lower()
    text = re.sub(r"[^a-z0-9 ]+", " ", text)
    return " ".join(w for w in text.split() if w not in _STOP)


def match_device(device, vulns):
    """Cross-references one discovered device against the KEV catalogue.

    device: {"ip","name","model","vendor","server","ports":[...],"services":[...]}
    Returns the list of KEV entries whose vendor the device is known to use.
    """
    hay_parts = [device.get("vendor"), device.get("model"), device.get("name"),
                 device.get("server")] + list(device.get("services") or [])
    hay = _norm(" ".join(p for p in hay_parts if p))
    if not hay:
        return []

    by_vendor = {}
    for v in vulns:
        by_vendor.setdefault(_norm(v.get("vendorProject", "")), []).append(v)

    hits, seen = [], set()
    for vendor_key, entries in by_vendor.items():
        if len(vendor_key) < 3:
            continue
        if vendor_key not in hay and vendor_key.replace(" ", "") not in hay.replace(" ", ""):
            continue
        for v in entries:
            cve = v.get("cveID")
            if cve in seen:
                continue
            product = _norm(v.get("product", ""))
            # product-level match ranks higher, but vendor-level is still valid
            v = dict(v)
            v["_product_match"] = bool(product) and product.split(" ")[0] in hay
            seen.add(cve)
            hits.append(v)
    hits.sort(key=lambda v: (v["_product_match"], v.get("dateAdded", "")), reverse=True)
    return hits


def summary_for_device(device, vulns, limit=40):
    hits = match_device(device, vulns)[:limit]
    cves = [h["cveID"] for h in hits]
    scores = epss(cves) if cves else {}
    for h in hits:
        s = scores.get(h["cveID"], {})
        h["epss"] = round(s.get("epss", 0) * 100, 1) if s else None
        h["epss_percentile"] = round(s.get("percentile", 0) * 100, 0) if s else None
    return hits
