"""NetOps local-network module inside Watcher.

Discovery and exposure checks from the NetOps Android app, running as a first
class Watcher app: same navigation, same database, same theme, so a scan taken
on the phone and a scan taken here land in one place.
"""
import json
import threading

from django.http import HttpResponse, JsonResponse
from django.utils.decorators import method_decorator
from django.views.decorators.clickjacking import xframe_options_sameorigin
from django.shortcuts import get_object_or_404, render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods

from netops_local import feeds, sample, scan
from netops_local.models import Device, Finding, KevMatch, LocalScan

def _embed(request):
    """The module is shown inside Watcher's React page at /netops (?embed=1):
    its own rail is then hidden and Watcher's sidebar stays the only navigation."""
    return request.GET.get("embed") == "1"


_state = {"running": False, "scan_id": None, "done": 0, "phase": "idle", "log": []}


# ------------------------------------------------------------------ pages

@xframe_options_sameorigin
def overview(request):
    last = LocalScan.objects.first()
    devices = list(Device.objects.filter(scan=last)) if last else []
    findings = Finding.objects.filter(device__scan=last) if last else Finding.objects.none()
    kev, meta = feeds.kev_cached_only()
    return render(request, "netops_local/overview.html", {
        "page": "netops", "embed": _embed(request), "last": last, "devices": devices,
        "device_count": len(devices),
        "exposed": findings.filter(state="exposed").count(),
        "ports": sum(len(d.ports or []) for d in devices),
        "matches": KevMatch.objects.filter(device__scan=last).count() if last else 0,
        "kev": meta, "state": _state,
        "mode": scan.mode(),
    })


@xframe_options_sameorigin
def devices(request):
    last = LocalScan.objects.first()
    rows = Device.objects.filter(scan=last) if last else Device.objects.none()
    return render(request, "netops_local/devices.html",
                  {"page": "netops", "embed": _embed(request), "devices": rows, "last": last,
                   "mode": scan.mode(), "kev": feeds.kev_cached_only()[1]})


@xframe_options_sameorigin
def device_detail(request, pk):
    d = get_object_or_404(Device, pk=pk)
    return render(request, "netops_local/device.html", {
        "page": "netops", "embed": _embed(request), "device": d,
        "findings": d.findings.all(), "matches": d.kev_matches.all(),
        "mode": scan.mode(), "kev": feeds.kev_cached_only()[1],
    })


@xframe_options_sameorigin
def exposure(request):
    last = LocalScan.objects.first()
    rows = Finding.objects.filter(device__scan=last) if last else Finding.objects.none()
    state = request.GET.get("state")
    if state:
        rows = rows.filter(state=state)
    return render(request, "netops_local/exposure.html",
                  {"page": "netops", "embed": _embed(request), "findings": rows, "last": last,
                   "filter": state or "", "mode": scan.mode(),
                   "kev": feeds.kev_cached_only()[1]})


@xframe_options_sameorigin
def threats(request):
    kev, meta = feeds.kev_cached_only()
    q = request.GET.get("q", "").strip().lower()
    rows = [v for v in kev
            if not q or q in json.dumps(v, ensure_ascii=False).lower()]
    rows.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
    return render(request, "netops_local/threats.html", {
        "page": "netops", "embed": _embed(request), "rows": rows[:150], "total": len(rows),
        "meta": meta, "q": request.GET.get("q", ""),
        "mode": scan.mode(), "kev": meta,
    })


# -------------------------------------------------------------------- api

@csrf_exempt
def api_start(request):
    if _state["running"]:
        return JsonResponse({"ok": False, "error": "فحص قيد التنفيذ"}, status=409)

    ip = scan.effective_ip()
    sample_mode = ip is None
    if sample_mode:
        payload = sample.build()
    else:
        payload = None

    s = LocalScan.objects.create(
        subnet=(scan.subnet_of(ip) if ip else "192.168.10"),
        self_ip=ip or "192.168.10.42",
        gateway=(scan.gateway() or "192.168.10.1") if ip else "192.168.10.1",
        mac=(scan.local_mac() if ip else "F4:7B:5E:11:22:33"),
        note="", finished=True,
    )
    _state.update(running=True, scan_id=s.id, done=0, phase="discovery", log=[])

    if sample_mode:
        _persist(s, payload["devices"], "")
        _state.update(running=False, phase="idle", done=254)
        return JsonResponse({"ok": True, "scan_id": s.id, "mode": "deterministic"})

    def run():
        try:
            found = {}
            for entry in scan.ssdp_discover(timeout=3):
                found.setdefault(entry["ip"], {}).update(entry)
                found[entry["ip"]].setdefault("by", []).append("SSDP")
            for entry in scan.mdns_query(timeout=3):
                found.setdefault(entry["ip"], {}).update(entry)
                found[entry["ip"]].setdefault("by", []).append("mDNS")
            for entry in scan.wsd_probe(timeout=2):
                found.setdefault(entry["ip"], {}).update(entry)
                found[entry["ip"]].setdefault("by", []).append("ONVIF")
            arp = scan.arp_table()
            for addr, mac in arp.items():
                found.setdefault(addr, {}).setdefault("mac", mac)
                found[addr].setdefault("by", []).append("ARP")

            _state["phase"] = "sweep"
            subnet = s.subnet
            scan.sweep(subnet,
                       on_host=lambda a, p: found.setdefault(a, {}).update({"ports": p}),
                       on_progress=lambda n: _state.update(done=n))
            _state["phase"] = "exposure"

            devices = []
            for addr, info in sorted(found.items()):
                ports = info.get("ports") or []
                if not ports and addr not in arp:
                    continue
                mac = info.get("mac") or arp.get(addr, "")
                devices.append({
                    "ip": addr,
                    "name": info.get("name", ""),
                    "model": info.get("model", ""),
                    "vendor": info.get("vendor") or scan.vendor_from_mac(mac) or "",
                    "mac": mac,
                    "server": info.get("server") or scan.server_banner(addr, ports) or "",
                    "ports": ports,
                    "services": sorted({scan.label(p) for p in ports}),
                    "sources": sorted(set(info.get("by", []))) or ["TCP sweep"],
                    "findings": scan.inspect_device(addr, ports) if ports else [],
                })
            _persist(s, devices, "")
        except Exception as exc:                       # noqa: BLE001
            _state["log"].append(f"خطأ: {exc}")
        finally:
            _state.update(running=False, phase="idle")

    threading.Thread(target=run, daemon=True).start()
    return JsonResponse({"ok": True, "scan_id": s.id, "mode": "live"})


def _persist(s, devices, note):
    vulns, _meta = feeds.load_kev()
    for d in devices:
        dev = Device.objects.create(
            scan=s, ip=d.get("ip", ""), name=(d.get("name") or "")[:120],
            model_name=(d.get("model") or "")[:120], vendor=(d.get("vendor") or "")[:80],
            mac=d.get("mac", ""), server=(d.get("server") or "")[:160],
            ports=d.get("ports", []), services=d.get("services", []),
            discovered_by=d.get("sources", []),
        )
        for f in d.get("findings", []):
            Finding.objects.create(device=dev, check_id=(f.get("check") or "")[:16],
                                   title=(f.get("title") or "")[:200],
                                   state=f.get("state", "unavailable"),
                                   detail=f.get("detail", ""),
                                   evidence=f.get("evidence", ""))
        for hit in feeds.summary_for_device(
                {"vendor": dev.vendor, "model": dev.model_name, "name": dev.name,
                 "server": dev.server, "services": dev.services}, vulns, limit=30):
            KevMatch.objects.create(
                device=dev, cve=hit["cveID"], vendor=hit.get("vendorProject", "")[:80],
                product=hit.get("product", "")[:160],
                name=hit.get("vulnerabilityName", "")[:300],
                date_added=hit.get("dateAdded", ""),
                ransomware=hit.get("knownRansomwareCampaignUse", ""),
                epss=hit.get("epss"), product_match=bool(hit.get("_product_match")),
            )
    s.finished = True
    s.save()


def api_status(request, pk):
    s = get_object_or_404(LocalScan, pk=pk)
    return JsonResponse({
        "running": _state["running"], "phase": _state["phase"], "done": _state["done"],
        "finished": s.finished, "devices": s.devices.count(),
        "exposed": Finding.objects.filter(device__scan=s, state="exposed").count(),
        "log": _state["log"][-12:],
    })


@csrf_exempt
def api_recheck(request, pk):
    d = get_object_or_404(Device, pk=pk)
    if scan.effective_ip() is None:
        return JsonResponse({"ok": False, "error": "هذه النسخة تعمل ببيانات حتمية"}, status=400)
    findings = scan.inspect_device(d.ip, d.ports or [])
    d.findings.all().delete()
    for f in findings:
        Finding.objects.create(device=d, check_id=f["check"][:16], title=f["title"][:200],
                               state=f["state"], detail=f.get("detail", ""),
                               evidence=f.get("evidence", ""))
    return JsonResponse({"ok": True, "findings": len(findings), "exposed": d.exposed})


@csrf_exempt
def api_kev_refresh(request):
    try:
        vulns, meta = feeds.load_kev(force=True)
        return JsonResponse({"ok": True, "count": len(vulns), "meta": meta})
    except Exception as exc:                           # noqa: BLE001
        return JsonResponse({"ok": False, "error": str(exc)}, status=502)


@csrf_exempt
@require_http_methods(["POST"])
def api_ingest(request):
    """The Android app posts its scan here; devices land in the Watcher database."""
    try:
        payload = json.loads(request.body.decode("utf-8"))
    except Exception:                                  # noqa: BLE001
        return JsonResponse({"ok": False, "error": "JSON غير صالح"}, status=400)
    s = LocalScan.objects.create(
        subnet=payload.get("subnet", ""), self_ip=payload.get("self_ip", ""),
        gateway=payload.get("gateway", ""), mac=payload.get("mac", ""),
        note="من تطبيق NetOps", finished=True)
    _persist(s, payload.get("devices", []), "من تطبيق NetOps")
    return JsonResponse({"ok": True, "scan_id": s.id, "devices": s.devices.count()})


def api_export(request, pk):
    s = get_object_or_404(LocalScan, pk=pk)
    resp = HttpResponse(content_type="text/csv; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="netops-{s.id}.csv"'
    resp.write("\ufeff")
    resp.write("ip,name,vendor,model,mac,ports,check,state,title\n")
    for d in s.devices.all():
        for f in (list(d.findings.all()) or [None]):
            resp.write(",".join([
                d.ip, f'"{d.name}"', f'"{d.vendor}"', f'"{d.model_name}"', d.mac,
                " ".join(map(str, d.ports or [])),
                f.check_id if f else "", f.state if f else "", f'"{f.title if f else ""}"',
            ]) + "\n")
    return resp
