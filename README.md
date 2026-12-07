# NetOps · BLACK OPS — Mobile Recon Suite · DeviceOps

Professional cyber ops suite **inside the NetOps Android app** — Black Ops classified aesthetic (pure black + gold clearance + terminal green).

## Download — v3.18 DeviceOps

**[NetOps-3.18-DeviceOps.apk](../../releases/latest)** · release `netops-3.18-deviceops`

```
SHA-256: 772e9924bfbfdb951f483a503d1d32476be4d5563d84f12c0bdf4a161314a8a8
```

## What's new in 3.18 — tools fused into device cards

When a device appears on the same LAN, its **card itself** now carries the tools:

- **⚡ تحكم** — smart control button that picks SSH / VNC / Telnet / ADB / SMB / RDP / Web / RTSP by open ports (opens the real activity with proper extras)
- **⬢ أدوات الجهاز · مدمجة** — horizontal chip row on every device card:
  🔍 فحص شامل · 🌐 أمن الويب · 📂 مسارات · 🔐 TLS · 🛡️ Nikto · 💉 ثغرات · 🔑 افتراضي · 📡 منافس · 🕵️ Shodan · 🌍 Geo · 🧬 بصمة
- Each chip runs the **real** ProSuite backend (live sockets / free APIs) against **that device's IP**, results in an intel-feed dialog
- No more separate tool menus for device work — the flow is: **discover → card → control/scan**

## Stack (classes.dex + classes2.dex)

- BLACK OPS restyle v3.17 base (pure #050506 + gold #c9a227 + terminal green)
- DeviceOps fused control layer (new)
- ProSuite / HackSuite / OSINT / web / crypto modules
