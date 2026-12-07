"""Discovery and exposure checks — the capabilities the NetOps app performs on a
phone, running on the platform instead.

Two layers:
  · discovery: SSDP / mDNS / WS-Discovery multicast, the ARP table, UPnP root
    descriptions, HTTP Server headers — names devices publish themselves.
  · exposure: read-only checks for services that answer without authentication
    (RTSP DESCRIBE, ONVIF GetDeviceInformation, MQTT CONNECT, UPnP IGD,
    directory listings, HTTP auth state).

Nothing here authenticates, writes, or exploits anything. Every finding carries
the raw response as evidence.
"""

import http.client
import os
import ipaddress
import re
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

PORTS = [80, 443, 22, 23, 554, 8080, 8081, 8443, 9100, 445,
         139, 3389, 5900, 631, 1883, 8000, 8008, 8009, 53, 67,
         161, 427, 1900, 5000, 5001, 7547, 8088, 8888, 9000, 49152,
         62078, 32400, 548, 111, 102, 502, 20000, 47808, 44818]

PORT_LABELS = {
    80: "HTTP", 443: "HTTPS", 22: "SSH", 23: "Telnet", 554: "RTSP",
    8080: "HTTP-alt", 8081: "MJPEG", 8443: "HTTPS-alt", 9100: "Printer",
    445: "SMB", 139: "NetBIOS", 3389: "RDP", 5900: "VNC", 631: "IPP",
    1883: "MQTT", 8000: "HTTP-alt", 8008: "HTTP-alt", 8009: "Cast",
    53: "DNS", 67: "DHCP", 161: "SNMP", 427: "SLP", 1900: "UPnP",
    5000: "HTTP-alt", 5001: "HTTPS-alt", 7547: "TR-069", 8088: "HTTP-alt",
    8888: "HTTP-alt", 9000: "HTTP-alt", 49152: "UPnP", 62078: "iPhone",
    32400: "Plex", 548: "AFP", 111: "RPC", 102: "S7/PLC", 502: "Modbus",
    20000: "DNP3", 47808: "BACnet", 44818: "EtherNet/IP",
}

WEB_PORTS = {80, 443, 8000, 8080, 8088, 8081, 8443, 8888, 9000, 8008, 5000, 5001, 7547}
STREAM_PORTS = {554, 8081, 8000, 8554}

OUI = {
    "F4:7B:5E": "Samsung", "8C:77:12": "Samsung", "34:23:BA": "Samsung", "E8:50:8B": "Samsung",
    "3C:5A:B4": "Google", "F4:F5:D8": "Google", "94:EB:2C": "Google",
    "F0:18:98": "Apple", "A4:83:E7": "Apple", "DC:A9:04": "Apple",
    "64:B4:73": "Xiaomi", "78:11:DC": "Xiaomi", "48:DB:50": "Huawei", "E0:24:7F": "Huawei",
    "44:19:B6": "Hikvision", "C0:56:E3": "Hikvision", "BC:AD:28": "Hikvision",
    "3C:EF:8C": "Dahua", "90:02:A9": "Dahua", "00:12:12": "Axis", "AC:CC:8E": "Axis",
    "B0:BE:76": "TP-Link", "50:C7:BF": "TP-Link", "A4:2B:B0": "TP-Link", "EC:08:6B": "TP-Link",
    "2C:3A:FD": "ASUS", "04:D4:C4": "ASUS", "00:24:B2": "Netgear", "A0:40:A0": "Netgear",
    "F0:9F:C2": "Ubiquiti", "78:8A:20": "Ubiquiti", "74:AC:B9": "Ubiquiti",
    "00:11:32": "Synology", "24:5E:BE": "QNAP", "00:00:48": "Epson", "AC:18:26": "Epson",
    "00:1B:A9": "Brother", "30:05:5C": "Brother", "94:57:A5": "HP", "00:1F:29": "HP",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "00:0E:8C": "Siemens", "20:87:56": "Siemens", "00:90:E8": "Schneider Electric",
    "00:60:35": "Rockwell", "18:B4:30": "Nest", "44:65:0D": "Amazon",
}


def label(port):
    return PORT_LABELS.get(port, "TCP")


def is_web(port):
    return port in WEB_PORTS


def is_stream(port):
    return port in STREAM_PORTS


# ------------------------------------------------------------------ host

def mode():
    """how this instance assesses 'the local network'; see netops_local/docs.md

    auto   — real scan when the host is on a private network, else deterministic
    sweep  — always probe the real interface
    sample — never touch the network, derive everything from a seeded generator
    """
    return os.environ.get("NETOPS_MODE", "auto").lower()


def local_ip():
    """Primary IPv4 of this machine, by opening a UDP socket toward the internet."""
    candidates = []
    for target in ("8.8.8.8", "1.1.1.1"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.6)
            s.connect((target, 80))
            candidates.append(s.getsockname()[0])
            s.close()
        except Exception:                              # noqa: BLE001
            continue
    for c in candidates:
        if not c.startswith("127."):
            return c
    return candidates[0] if candidates else None


def private(ip):
    if not ip:
        return False
    return (ip.startswith("10.") or ip.startswith("192.168.")
            or ip.startswith("172.16.") or ip.startswith("172.17.")
            or ip.startswith("172.18.") or ip.startswith("172.19."))


def effective_ip():
    """The address the platform should treat as 'this host'."""
    ip = local_ip()
    if mode() == "sample":
        return None
    if mode() == "sweep":
        return ip
    return ip if private(ip) else None


def local_mac():
    try:
        with open("/sys/class/net/eth0/address") as fh:
            return fh.read().strip().upper()
    except Exception:                                  # noqa: BLE001
        pass
    try:
        out = subprocess.run(["cat", "/sys/class/net/wlan0/address"],
                             capture_output=True, text=True, timeout=3)
        if out.returncode == 0:
            return out.stdout.strip().upper()
    except Exception:                                  # noqa: BLE001
        pass
    return "غير متاح"


def gateway():
    """Default gateway from /proc/net/route (little-endian hex)."""
    try:
        with open("/proc/net/route") as fh:
            for line in fh.readlines()[1:]:
                f = line.split()
                if len(f) > 2 and f[1] == "00000000":
                    packed = struct.pack("<L", int(f[2], 16))
                    return socket.inet_ntoa(packed)
    except Exception:                                  # noqa: BLE001
        pass
    return None


def subnet_of(ip):
    return ip.rsplit(".", 1)[0] if ip and ip.count(".") == 3 else None


# ------------------------------------------------------------- port sweep

def probe_port(ip, port, timeout=0.25):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    finally:
        s.close()


def sweep_host(ip, on_port=None):
    open_ports = []
    for port in PORTS:
        if probe_port(ip, port):
            open_ports.append(port)
            if on_port:
                on_port(port)
    return open_ports


def sweep(subnet, on_host=None, on_progress=None, workers=64):
    """Scans the /24 around the gateway. Calls on_host(ip, [ports])."""
    hosts = [f"{subnet}.{i}" for i in range(1, 255)]
    done = [0]
    lock = threading.Lock()

    def work(ip):
        ports = sweep_host(ip)
        with lock:
            done[0] += 1
            if on_progress:
                on_progress(done[0])
        if ports and on_host:
            on_host(ip, ports)
        return ip, ports

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(work, hosts))


# -------------------------------------------------------------- discovery

def http_head(ip, port, path="/", timeout=2.0, https=False):
    """Returns (status, headers-dict, body-snippet)."""
    try:
        conn = (http.client.HTTPSConnection(ip, port, timeout=timeout)
                if https or port in (443, 8443, 5001) else
                http.client.HTTPConnection(ip, port, timeout=timeout))
        conn.request("HEAD", path, headers={"User-Agent": "Watcher-NetOps/1.0"})
        resp = conn.getresponse()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, hdrs, ""
    except Exception:                                  # noqa: BLE001
        return None, {}, ""


def http_get(ip, port, path="/", timeout=3.0, https=False):
    try:
        conn = (http.client.HTTPSConnection(ip, port, timeout=timeout)
                if https or port in (443, 8443, 5001) else
                http.client.HTTPConnection(ip, port, timeout=timeout))
        conn.request("GET", path, headers={"User-Agent": "Watcher-NetOps/1.0"})
        resp = conn.getresponse()
        body = resp.read(120_000).decode("utf-8", "replace")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, hdrs, body
    except Exception:                                  # noqa: BLE001
        return None, {}, ""


def ssdp_discover(timeout=3.0):
    """SSDP M-SEARCH; returns [{ip, server, st, location, usn}]."""
    msg = ("M-SEARCH * HTTP/1.1\r\n"
           "HOST: 239.255.255.250:1900\r\n"
           'MAN: "ssdp:discover"\r\n'
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    found = {}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
        s.settimeout(timeout)
        s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(8192)
            except socket.timeout:
                break
            text = data.decode("latin-1", "replace")
            entry = found.setdefault(addr[0], {"ip": addr[0]})
            for key, field in (("SERVER", "server"), ("ST", "st"),
                               ("LOCATION", "location"), ("USN", "usn")):
                m = re.search(rf"^{key}:\s*(.+)$", text, re.I | re.M)
                if m:
                    entry.setdefault(field, m.group(1).strip())
        s.close()
    except Exception:                                  # noqa: BLE001
        pass
    return list(found.values())


def mdns_query(timeout=2.5):
    """Listens for mDNS answers to a few service queries; returns [{ip, name, service}]."""
    services = ["_services._dns-sd._udp.local", "_http._tcp.local", "_onvif._tcp.local",
                "_ipp._tcp.local", "_googlecast._tcp.local", "_airplay._tcp.local",
                "_smb._tcp.local", "_ssh._tcp.local"]
    results = {}

    def build(question):
        header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
        q = b""
        for part in question.split("."):
            if part:
                q += bytes([len(part)]) + part.encode()
        q += b"\x00" + struct.pack(">HH", 12, 1)
        return header + q

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", 5353))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     socket.inet_aton("224.0.0.251") + socket.inet_aton("0.0.0.0"))
        s.settimeout(0.4)
        for svc in services:
            s.sendto(build(svc), ("224.0.0.251", 5353))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(9000)
            except socket.timeout:
                continue
            text = data.decode("latin-1", "replace")
            ip = addr[0]
            svc = None
            for candidate in services:
                short = candidate.split(".")[0].lstrip("_")
                if short and short in text:
                    svc = candidate.split(".")[1] if "." in candidate else short
                    break
            name = None
            m = re.search(r"([A-Za-z0-9][\x20-\x7E]{1,40})\._([a-z0-9-]+)\._tcp", text)
            if m:
                name = m.group(1)
            entry = results.setdefault(ip, {"ip": ip})
            if name:
                entry.setdefault("name", name)
            if svc:
                entry.setdefault("service", svc.split(".")[1])
        s.close()
    except Exception:                                  # noqa: BLE001
        pass
    return list(results.values())


def wsd_probe(timeout=2.5):
    """WS-Discovery probe for ONVIF cameras."""
    body = ('<?xml version="1.0" encoding="UTF-8"?>'
            '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
            'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
            'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
            '<e:Header><w:MessageID>uuid:watcher-netops</w:MessageID>'
            '<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
            '<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>'
            '</e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types>'
            '</d:Probe></e:Body></e:Envelope>').encode()
    out = {}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(0.5)
        s.sendto(body, ("239.255.255.250", 3702))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(8192)
            except socket.timeout:
                continue
            text = data.decode("utf-8", "replace")
            scopes = re.search(r"<d:Scopes>(.*?)</d:Scopes>", text, re.S)
            entry = out.setdefault(addr[0], {"ip": addr[0], "service": "ONVIF"})
            if scopes:
                m = re.search(r"name/([^\s/]+)", scopes.group(1))
                if m:
                    entry["name"] = m.group(1)
                m = re.search(r"hardware/([^\s/]+)", scopes.group(1))
                if m:
                    entry["model"] = m.group(1)
        s.close()
    except Exception:                                  # noqa: BLE001
        pass
    return list(out.values())


def arp_table():
    """IP → MAC for hosts this machine has talked to."""
    table = {}
    try:
        with open("/proc/net/arp") as fh:
            for line in fh.readlines()[1:]:
                f = line.split()
                if len(f) >= 4 and re.match(r"^\d+\.\d+\.\d+\.\d+$", f[0]):
                    mac = f[3].upper()
                    if mac != "00:00:00:00:00:00":
                        table[f[0]] = mac
    except Exception:                                  # noqa: BLE001
        pass
    return table


def vendor_from_mac(mac):
    if not mac or len(mac) < 8:
        return None
    return OUI.get(mac[:8].replace("-", ":").upper())


# -------------------------------------------------------------- exposure

def check_rtsp(ip, port=554):
    evidence, state = "", "unavailable"
    try:
        s = socket.create_connection((ip, port), timeout=2.5)
        s.settimeout(2.5)
        s.sendall(f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\n"
                  f"User-Agent: Watcher-NetOps/1.0\r\n\r\n".encode())
        first = s.recv(2048).decode("latin-1", "replace")
        s.sendall(f"DESCRIBE rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 2\r\n"
                  f"Accept: application/sdp\r\nUser-Agent: Watcher-NetOps/1.0\r\n\r\n".encode())
        second = s.recv(8192).decode("latin-1", "replace")
        s.close()
        evidence = f"OPTIONS →\n{first}\n\nDESCRIBE →\n{second}"
        if "200" in second.split("\n")[0] and ("v=0" in second or "m=video" in second):
            state = "exposed"
            detail = "الكاميرا تعيد وصف البث (SDP) دون أي مصادقة — البث متاح لكل من يطلبه."
        elif "401" in second or "403" in second:
            state = "protected"
            detail = "الجهاز يرفض الوصف دون مصادقة (401/403). سلوك صحيح."
        else:
            detail = "خدمة RTSP موجودة ولم تُعِد وصفاً للبث."
    except Exception as exc:                            # noqa: BLE001
        detail = f"تعذّر إكمال المحادثة: {type(exc).__name__}"
    return {"check": "RTSP", "title": "بث كاميرا بلا مصادقة", "state": state,
            "detail": detail, "evidence": evidence[:3000]}


def check_onvif(ip, port=80):
    body = ('<?xml version="1.0" encoding="UTF-8"?>'
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
            '<s:Body><GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/>'
            '</s:Body></s:Envelope>')
    detail, evidence, state = "لم يستجب أي مسار ONVIF.", "", "unavailable"
    for path in ("/onvif/device_service", "/onvif/services"):
        try:
            conn = http.client.HTTPConnection(ip, port, timeout=3)
            conn.request("POST", path, body=body.encode(),
                         headers={"Content-Type": "application/soap+xml; charset=utf-8",
                                  "User-Agent": "Watcher-NetOps/1.0"})
            resp = conn.getresponse()
            text = resp.read(200_000).decode("utf-8", "replace")
            conn.close()
            evidence = f"{path} → HTTP {resp.status}\n{text[:2500]}"
            if resp.status == 200 and ("Manufacturer" in text or "FirmwareVersion" in text):
                manu = re.search(r"<[^>]*Manufacturer>([^<]+)<", text)
                model = re.search(r"<[^>]*Model>([^<]+)<", text)
                state = "exposed"
                detail = ("استجاب ONVIF لطلب معلومات الجهاز دون مصادقة"
                          + (f" · المُصنّع: {manu.group(1)}" if manu else "")
                          + (f" · الطراز: {model.group(1)}" if model else "") + ".")
                return {"check": "ONVIF", "title": "كاميرا تسلّم معلوماتها بلا مصادقة",
                        "state": state, "detail": detail, "evidence": evidence}
            if resp.status in (401, 403) or "NotAuthorized" in text:
                return {"check": "ONVIF", "title": "ONVIF يطلب مصادقة",
                        "state": "protected",
                        "detail": f"الجهاز يرفض طلبات ONVIF دون مصادقة ({resp.status}).",
                        "evidence": evidence}
        except Exception:                              # noqa: BLE001
            continue
    return {"check": "ONVIF", "title": "لا خدمة ONVIF ظاهرة", "state": state,
            "detail": detail, "evidence": evidence}


def check_mqtt(ip, port=1883):
    try:
        s = socket.create_connection((ip, port), timeout=2.5)
        s.settimeout(2.5)
        client_id = b"watcher-netops"
        var = (b"\x00\x04MQTT\x04\x02\x00\x3c" + bytes([len(client_id)]) + client_id)
        s.sendall(b"\x10" + bytes([len(var)]) + var)
        ack = s.recv(4)
        s.close()
        evidence = "CONNECT (بلا بيانات دخول) → " + " ".join(f"{b:02X}" for b in ack)
        if len(ack) >= 4 and ack[0] == 0x20:
            rc = ack[3]
            if rc == 0:
                return {"check": "MQTT", "title": "وسيط رسائل MQTT مفتوح للجميع",
                        "state": "exposed",
                        "detail": "قَبِل الاتصال دون كلمة سر (CONNACK 0) — كل القنوات متاحة للقراءة والنشر.",
                        "evidence": evidence}
            if rc in (4, 5):
                return {"check": "MQTT", "title": "MQTT يطلب مصادقة", "state": "protected",
                        "detail": f"رفض الاتصال بلا بيانات دخول (رمز {rc}).", "evidence": evidence}
        return {"check": "MQTT", "title": "MQTT غير مؤكد", "state": "unavailable",
                "detail": "المنفذ مفتوح ولم يصل CONNACK واضح.", "evidence": evidence}
    except Exception as exc:                            # noqa: BLE001
        return {"check": "MQTT", "title": "لا استجابة MQTT", "state": "unavailable",
                "detail": f"تعذّر الاتصال: {type(exc).__name__}", "evidence": ""}


def check_upnp(ip, port=80):
    for path in ("/rootDesc.xml", "/upnp/IGD.xml", "/description.xml", "/gatedesc.xml"):
        status, _, body = http_get(ip, port, path)
        if status == 200 and body:
            if ("WANIPConnection" in body or "WANPPPConnection" in body) and "controlURL" in body:
                ctrl = re.search(r"<controlURL>([^<]+)<", body)
                name = re.search(r"<friendlyName>([^<]+)<", body)
                return {"check": "UPnP", "title": "بوابة تسمح بتحويل المنافذ لأي جهاز",
                        "state": "exposed",
                        "detail": ("وصف UPnP يعرض خدمة WANIPConnection مع مسار تحكم مفتوح"
                                   + (f" · {name.group(1)}" if name else "")
                                   + ". أي جهاز على الشبكة يستطيع طلب تحويل منفذ دون كلمة سر."),
                        "evidence": f"{path} → HTTP 200\ncontrolURL: "
                                    + (ctrl.group(1) if ctrl else "?") + "\n\n" + body[:1800]}
    return {"check": "UPnP", "title": "لا وصف UPnP عام", "state": "unavailable",
            "detail": "لم يُعرض وصف UPnP على هذا المنفذ.", "evidence": ""}


def check_dirs(ip, port=80):
    for path in ("/", "/cgi-bin/", "/admin/", "/images/", "/tmp/", "/DCIM/"):
        status, _, body = http_get(ip, port, path)
        if status == 200 and body and ("Index of /" in body or "Parent Directory" in body):
            return {"check": "DIR", "title": "قائمة ملفات مفتوحة", "state": "exposed",
                    "detail": f"المسار {path} يعرض محتوى المجلد لكل من يطلبه.",
                    "evidence": f"{path} → HTTP 200\n{body[:1800]}"}
    status, _, body = http_get(ip, port, "/.git/config")
    if status == 200 and body and "[core]" in body:
        return {"check": "DIR", "title": "مجلد .git مكشوف", "state": "exposed",
                "detail": "سيرة مستودع الشيفرة متاحة للقراءة — تسريب كود المصدر.",
                "evidence": f"/.git/config → HTTP 200\n{body[:1200]}"}
    return {"check": "DIR", "title": "لا مجلد مكشوف", "state": "protected",
            "detail": "لا قائمة مجلدات ولا ملف .git مكشوف.", "evidence": ""}


def check_auth(ip, port=80):
    for path in ("/login", "/admin", "/", "/index.html"):
        status, headers, body = http_get(ip, port, path)
        if status == 401:
            return {"check": "AUTH", "title": "صفحة إدارة محمية", "state": "protected",
                    "detail": "الجهاز يطلب مصادقة قبل عرض الصفحة (401).",
                    "evidence": f"{path} → HTTP 401"}
        if status == 200 and body and ('type="password"' in body or "type=password" in body):
            return {"check": "AUTH", "title": "صفحة دخول تعمل وتطلب كلمة سر",
                    "state": "protected",
                    "detail": "الصفحة موجودة وتطلب بيانات دخول — لا تُجرَّب أي كلمة سر.",
                    "evidence": f"{path} → HTTP 200\n{body[:800]}"}
    return {"check": "AUTH", "title": "لا صفحة إدارة", "state": "unavailable",
            "detail": "لم تظهر صفحة دخول على المسارات المعتادة.", "evidence": ""}


def check_closed_ports(ip, ports):
    """A device exposing remote-access services is a risk even when it authenticates."""
    findings = []
    remote = {23: "Telnet — جلسة إدارة غير مشفّرة",
              445: "SMB — مشاركة ملفات ويندوز",
              3389: "RDP — سطح مكتب بعيد",
              5900: "VNC — سطح مكتب بعيد",
              9100: "طباعة خام بلا مصادقة",
              102: "S7comm — متحكم صناعي",
              502: "Modbus — بروتوكول صناعي بلا مصادقة أصلية"}
    for port, title in remote.items():
        if port in ports:
            findings.append({
                "check": "SURFACE", "title": title,
                "state": "exposed" if port in (23, 9100, 102, 502) else "warning",
                "detail": f"المنفذ {port} ({label(port)}) مفتوح. "
                          + ("البروتوكول لا يوفّر مصادقة أصلية." if port in (23, 9100, 102, 502)
                             else "الخدمة تطلب مصادقة لكن ظهورها على الشبكة يزيد سطح الهجوم."),
                "evidence": f"TCP {ip}:{port} مفتوح",
            })
    return findings


def inspect_device(ip, ports):
    """Runs every applicable read-only check for one host."""
    findings = []
    pset = set(ports)
    if 554 in pset:
        findings.append(check_rtsp(ip))
    web_port = 80 if 80 in pset else (8080 if 8080 in pset else None)
    if web_port:
        findings.append(check_onvif(ip, web_port))
        findings.append(check_upnp(ip, web_port))
        findings.append(check_dirs(ip, web_port))
        findings.append(check_auth(ip, web_port))
    if 1883 in pset:
        findings.append(check_mqtt(ip))
    findings.extend(check_closed_ports(ip, pset))
    return findings


def server_banner(ip, ports):
    """Server header from the device's own page, used to name it."""
    for port in (80, 8080, 8000, 8443, 443):
        if port not in ports:
            continue
        status, headers, _ = http_head(ip, port, https=port in (443, 8443))
        if headers.get("server"):
            return headers["server"]
    return None
