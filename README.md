# NetOps · NOCTURNE PRO

## Download — v4.1 ScreenGrab

**[NetOps-4.1-ScreenGrab.apk](../../releases/latest)** · release `netops-4.1-screengrab`

```
SHA-256: 8f22d7ba6dfafee1038153acb8586cdff239e800d4b6339b88066fe4a00c30cf
```

## v4.1 — screenshot FROM discovered device

**📷 لقطة** chip on every device card:

1. **IP Camera** → tries HTTP snapshot paths (20+ endpoints) + MJPEG first frame
2. **VNC session** → grabs the live framebuffer you already opened
3. Save PNG to `screenshots/` · attach evidence to Audit · share

**Reality check:** you cannot screenshot an arbitrary phone UI from WiFi alone —
needs authorized VNC, camera snapshot, or ADB on the target.

### Stack
NocturneUI · OpsCenter · ScreenGrab · AuditReport · GoNative · ProSuite
