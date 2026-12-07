# NetOps · FULL APP RESTYLE (BLACK OPS) · BLACK OPS — Mobile Recon Suite

Professional cyber ops suite **inside the NetOps Android app** — Black Ops classified aesthetic (pure black + gold clearance + terminal green) spy UI.

## Download
**Full app restyle:** every button, dialog, layout and theme — pure black + gold + terminal green.

**[NetOps-3.17-FullRestyle.apk](../../releases/latest)** · release `netops-3.15-watcher`

```
SHA-256: 0707aff30072de0a087772c5cb96854241dc21f247429dccaea8294d68fe22b1
```

## What's inside (classes2.dex)

### Live tools (real results — sockets / free APIs / device sensors)
| Category | Tools |
|----------|-------|
| **Network** | Port scan+banner, DNS (DoH A/MX/NS/TXT/CAA), traceroute/ping, **crt.sh** subdomains, **Shodan InternetDB**, IP geo+RDAP, **NVD CVE**, **Wayback**, local net scan |
| **Web** | Content discovery, Nikto-class audit, Nuclei-class templates, headers+tech, TLS cert, admin finder, sensitive files (.git/.env), SQLi detect, XSS reflect, open-redirect/CORS/CRLF, WPScan-class, robots/sitemap, HTTP repeater, default-creds probe |
| **WiFi/BLE/Device** | Live WiFi scan, WiFi security audit, live BLE scanner, device fingerprint, installed apps, network interfaces |
| **Crypto** | Hash ID/calc/crack (embedded wordlist), password gen+strength, B64/URL/HEX/ROT13 codec, AES/HMAC/JWT, **HIBP** pwned-password (k-anonymity) |
| **OSINT** | Email+MX+gravatar, username multi-site, phone country, search dorks |
| **Full** | FULL RECON chain |

### Pro Tool Guide (in-app, no omission)
ADB, scrcpy, Magisk, LSPosed, Frida, Objection, checkra1n, Metasploit, Havoc, Sliver, Mythic, Cobalt Strike, Nmap, Masscan, Wireshark, Bettercap, Responder, Impacket, NetExec, BloodHound, Rubeus, Kerbrute, Mimikatz, LinPEAS, WinPEAS, Burp, ZAP, SQLmap, ffuf, Gobuster, Dirsearch, Nikto, Nuclei, WPScan, XSStrike, Dalfox, httpx, Subfinder, Amass, Aircrack-ng, Wifite, Kismet, HackRF, RTL-SDR, URH, Ubertooth, btlejack, Osmocom, Flipper Zero, Hashcat, John, Hydra, Medusa, Patator, Ghidra, IDA, radare2, rizin, Cutter, x64dbg, Volatility, Shodan, Censys, Maltego, theHarvester, Recon-ng, SpiderFoot, GoPhish, PCILeech, PhishWatch, SIPVicious + methodology.

## UI
WATCHER-style: deep navy `#0A0E14` + live teal `#00D4AA`, stat cards, category sections, terminal console.

## Build
```bash
javac -encoding UTF-8 -source 8 -target 8 -cp android.jar -d classes src/com/ownkit/netops/*.java
(cd classes && zip -qr ../prosuite.jar .)
java -cp r8.jar com.android.tools.r8.D8 --release --min-api 24 --output dex prosuite.jar
# apktool b → inject classes2.dex → uber-apk-signer --allowResign
```

## Install
Uninstall old NetOps → install APK → button **🥷 BLACK OPS**.

versionCode **34** · versionName **3.17** · multidex · v2/v3 signed (debug keystore).

Authorized testing only.
