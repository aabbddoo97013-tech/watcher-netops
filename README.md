# NetOps · NOCTURNE PRO

## Download — v4.2 Agent

**[NetOps-4.2-Agent.apk](../../releases/latest)** · release `netops-4.2-agent`

```
SHA-256: bcc3cb183a5350f51deaf31d7d1fb5e1c190e44c3611f2ceff64a25f6e14fe1a
```

## v4.2 — consent-based remote agent (like TeamViewer)

Two roles in one APK (OpsCenter → WORKSPACE):

**📡 وكيل — هذا الجهاز** (target)
- Starts LAN agent on port 8873
- Shows 6-digit pairing code + IP
- Visible consent dialog for every screen request
- One-tap stop · no hidden mode · no self-propagation

**🎮 التحكم بوكيل** (controller)
- Enter agent IP + pairing code
- Device info · app list · files · **screen (with OS consent)** · toast

### Safeguards
- Pairing code required · system MediaProjection dialog each capture
- Agent only runs when user opens it · always stoppable
- No silent install · no permission bypass · no worm

Authorized admin of devices you own / have written permission.
