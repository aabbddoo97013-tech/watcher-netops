# NetOps · BLACK OPS — Mobile Recon Suite · GoNative

Professional cyber ops suite **inside the NetOps Android app** — Black Ops classified aesthetic.

## Download — v3.19 GoNative

**[NetOps-3.19-GoNative.apk](../../releases/latest)** · release `netops-3.19-gonative`

```
SHA-256: 8302d86bd40ebf6d3d838eed33374e8084f222e63cdc7d5d3879c3120f057766
```

## What's new in 3.19 — native Go engine

A real **Go binary** ships inside the APK (`lib/arm64-v8a/libnetops_go.so`) and is executed natively:

| Subcommand | What it does |
|------------|--------------|
| `scan` / `ports` | Concurrent TCP connect scan (common ports or custom ranges) |
| `http` | Status, security headers, title, redirects |
| `dns` | A/AAAA/MX/NS/TXT/CNAME |
| `banner` | Service banner grab |
| `tls` | Cert subject/issuer/SAN/days-left/cipher |
| `onvif` | WS-Discovery + HTTP device service probe (cameras) |
| `rtsp` | OPTIONS/DESCRIBE against camera paths (no auth bypass) |

### Integration
- `DeviceOps` device cards → chips call `ProSuite.goFirst()`
- Go runs first when packaged; Java tools remain as fallback
- `extractNativeLibs=true` so the binary lands in `nativeLibraryDir` and is executable

### Stack
- BLACK OPS restyle (v3.17) + DeviceOps fused cards (v3.18) + **GoNative engine (v3.19)**
- ProSuite / HackSuite / OSINT / web / crypto (Java) still available
