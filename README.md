# NetOps ProSuite — Mobile Recon Suite (APK)

Professional mobile reconnaissance / pentest helper suite built into the NetOps Android app.

## What's inside (classes2.dex)

### HackSuite (from 3.13)
- Full port scan 1–65535 + service fingerprint
- NVD CVE lookup
- Web tech fingerprint
- Sensitive path scan (~90 paths)
- TLS certificate check
- Service exposure (Redis/Mongo/ES/Docker/MQTT/ADB)
- Default credential checks (23 pairs + FTP anon + HTTP Basic)
- WiFi audit (read-only)
- All-in-one fullscan

### ProSuite (new in 3.14)
Native equivalents + operator guide for pro tooling:

| Tool | In-app capability |
|------|-------------------|
| ffuf / Gobuster / Dirsearch | `dirbrute` — content discovery (~400 paths, 32 threads) |
| Nikto | `nikto` — web server audit (methods, headers, info leaks, dangerous files) |
| Nuclei | `nuclei` — template-style vulnerability checks (XSS, CVE patterns, exposure) |
| WPScan | `wpscan` — WordPress enumeration + version/vuln hints |
| SQLmap | `sqli` — error-based SQLi **detection only** (no data extraction) |
| Hashcat / John | `hash` — hash identifier with john/hashcat modes |
| Burp / ZAP | `http` — raw HTTP request repeater |
| Full guide | `guide` — install & usage for Metasploit, BloodHound, Mimikatz, LinPEAS/WinPEAS, Ghidra/IDA, radare2, John, Hashcat, ZAP, Burp, SQLmap, ffuf, Gobuster, Nikto, WPScan, Responder, CME, Impacket, Wireshark, Aircrack-ng, GoPhish + methodology |

Heavyweight desktop tools (Metasploit, BloodHound, Mimikatz, Ghidra, etc.) ship as an in-app **Kali/Termux usage guide** — they cannot run inside a non-rooted Android app. Detection-only for SQLi; no exploit payloads.

## Build

```bash
# requires: JDK 8+, android.jar (API 34), apktool, r8/D8, uber-apk-signer
javac -encoding UTF-8 -source 8 -target 8 -cp android.jar -d classes \
  src/com/ownkit/netops/HackSuite.java src/com/ownkit/netops/ProSuite.java
(cd classes && zip -qr ../prosuite.jar .)
java -cp r8.jar com.android.tools.r8.D8 --release --min-api 24 --output dex prosuite.jar
# copy dex/classes.dex -> apktool-out/classes2.dex
# patch MainActivity.smali (see smali-patches/)
java -jar apktool.jar b apktool-out -o unsigned.apk
zip -j unsigned.apk classes2.dex
java -jar uber-apk-signer.jar -a unsigned.apk -o signed --allowResign
```

## Install

1. Uninstall any previous NetOps build (signature differs from original).
2. Install `NetOps-3.14-ProSuite.apk`.
3. Open app → button **PRO RECON** (after HackSuite).

## Version

- versionCode **31**, versionName **3.14**
- multidex: `classes.dex` (app) + `classes2.dex` (HackSuite + ProSuite)
- signed (debug keystore, v2/v3)

## License / use

Authorized testing only. You are responsible for compliance with local law.
