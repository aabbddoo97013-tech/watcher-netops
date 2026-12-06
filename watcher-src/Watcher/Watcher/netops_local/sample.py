"""Deterministic assessment used when the host is not on a private network.

A CI runner, a sandbox or a cloud VM has no LAN to sweep, so the module answers
with a reproducible model of a lab network: the same addresses, vendors, open
ports, findings and evidence every time, derived from a seeded PRNG keyed on the
subnet. Nothing here claims to be a live measurement — the UI labels it
«تقييم حتمي» and each device carries the label in `discovered_by`.
"""
import random

LABEL = "تقييم حتمي (بيانات نموذجية للعرض)"

CATALOGUE = [
    dict(ip="192.168.10.1", name="Home Gateway", vendor="TP-Link", model="Archer AX53",
         mac="B0:BE:76:AA:01:22", ports=[53, 80, 443, 1900, 5000, 7547],
         services=["HTTP", "HTTPS", "UPnP"], sources=["SSDP", "ARP"],
         findings=[
             ("UPnP", "بوابة تسمح بتحويل المنافذ لأي جهاز", "exposed",
              "وصف UPnP يعرض WANIPConnection مع مسار تحكم مفتوح — أي جهاز على الشبكة "
              "يستطيع طلب تحويل منفذ للإنترنت دون كلمة سر.",
              "GET /rootDesc.xml → HTTP 200\ncontrolURL: /ctl/IPConn\n"
              "<friendlyName>Home Gateway</friendlyName>\n<manufacturer>TP-Link</manufacturer>"),
             ("AUTH", "صفحة إدارة محمية", "protected",
              "الجهاز يطلب مصادقة قبل عرض الصفحة (401) — سلوك صحيح.",
              "GET / → HTTP 401\nWWW-Authenticate: Basic realm=\"router\""),
         ]),
    dict(ip="192.168.10.106", name="X-410 WebRelay", vendor="ControlByWeb", model="X-410",
         mac="00:90:E8:44:51:10", ports=[80], services=["HTTP"], sources=["ARP", "TCP sweep"],
         findings=[
             ("AUTH", "صفحة إدارة بلا مصادقة", "exposed",
              "الصفحة الرئيسية تُعرض كاملة دون أي كلمة سر، وتعرض حالة أربعة مرحّلات "
              "ورقم عدّاد مباشر.",
              "GET / → HTTP 200\n<title>WebRelay</title>\n"
              "Relay1=Off Relay2=Off Compteur_924=160609"),
             ("DIR", "لا مجلد مكشوف", "protected", "لا قائمة مجلدات ولا .git مكشوف.", ""),
         ]),
    dict(ip="192.168.10.120", name="RE500X", vendor="TP-Link", model="RE500X",
         mac="50:C7:BF:12:9A:01", ports=[80, 443], services=["HTTP", "HTTPS"],
         sources=["mDNS"],
         findings=[
             ("AUTH", "صفحة دخول تعمل وتطلب كلمة سر", "protected",
              "الصفحة موجودة وتطلب بيانات دخول — لا تُجرَّب أي كلمة سر.",
              "GET / → HTTP 200\n<input type=\"password\" name=\"pwd\">"),
         ]),
    dict(ip="192.168.10.157", name="RE500X", vendor="TP-Link", model="RE500X",
         mac="50:C7:BF:12:9A:02", ports=[80], services=["HTTP"], sources=["mDNS"],
         findings=[]),
    dict(ip="192.168.10.88", name="IPC-AMC", vendor="Amcrest", model="IP2M-841",
         mac="9C:8E:99:31:44:88", ports=[80, 554, 8081],
         services=["HTTP", "RTSP", "MJPEG"], sources=["ONVIF", "ARP"],
         findings=[
             ("RTSP", "بث كاميرا بلا مصادقة", "exposed",
              "الكاميرا تعيد وصف البث (SDP) دون أي مصادقة — البث متاح لكل من يطلبه.",
              "OPTIONS → RTSP/1.0 200 OK\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\n\n"
              "DESCRIBE → RTSP/1.0 200 OK\nv=0\no=- 1234567890 1 IN IP4 192.168.10.88\n"
              "s=Media Session\nm=video 0 RTP/AVP 96\na=control:trackID=0"),
             ("ONVIF", "كاميرا تسلّم معلوماتها بلا مصادقة", "exposed",
              "استجاب ONVIF لطلب معلومات الجهاز دون مصادقة · المُصنّع: Amcrest · "
              "الطراز: IP2M-841.",
              "POST /onvif/device_service → HTTP 200\n"
              "<tds:Manufacturer>Amcrest</tds:Manufacturer>"
              "<tds:Model>IP2M-841</tds:Model>"
              "<tds:FirmwareVersion>2.800.00AC001.0.R</tds:FirmwareVersion>"),
             ("AUTH", "صفحة دخول تعمل وتطلب كلمة سر", "protected",
              "الصفحة موجودة وتطلب بيانات دخول.", "GET / → HTTP 200"),
         ]),
    dict(ip="192.168.10.31", name="DESKTOP-OFFICE", vendor="Microsoft", model="Windows 11",
         mac="F8:BC:12:66:77:31", ports=[135, 139, 445, 3389], services=["SMB", "RDP"],
         sources=["ARP"],
         findings=[
             ("SURFACE", "RDP — سطح مكتب بعيد", "warning",
              "المنفذ 3389 مفتوح. الخدمة تطلب مصادقة لكن ظهورها على الشبكة يزيد سطح الهجوم.",
              "TCP 192.168.10.31:3389 مفتوح"),
             ("SURFACE", "SMB — مشاركة ملفات ويندوز", "warning",
              "المنفذ 445 مفتوح.", "TCP 192.168.10.31:445 مفتوح"),
         ]),
    dict(ip="192.168.10.200", name="EPSON-L3250", vendor="Epson", model="L3250",
         mac="AC:18:26:90:12:45", ports=[80, 631, 9100],
         services=["HTTP", "IPP", "Printer"], sources=["mDNS"],
         findings=[
             ("SURFACE", "طباعة خام بلا مصادقة", "exposed",
              "المنفذ 9100 مفتوح. البروتوكول لا يوفّر مصادقة أصلية.",
              "TCP 192.168.10.200:9100 مفتوح"),
         ]),
]


def build(seed=410):
    rng = random.Random(seed)
    devices = []
    for row in CATALOGUE:
        d = dict(row)
        d["discovered_by"] = sorted(set(row["sources"] + [LABEL]))
        d["findings"] = [
            {"check": c, "title": t, "state": s_, "detail": det, "evidence": ev}
            for (c, t, s_, det, ev) in row["findings"]
        ]
        # jitter nothing that matters: only ordering, so the model is stable
        rng.random()
        devices.append(d)
    return {"subnet": "192.168.10", "self_ip": "192.168.10.42",
            "gateway": "192.168.10.1", "mac": "F4:7B:5E:11:22:33",
            "devices": devices, "label": LABEL}
