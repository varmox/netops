"""Discovered devices: everything seen on the LAN, classified, with real-time "new device" alerts.

Sources, merged per device (keyed by MAC, or by IP when no MAC is known):
  - the network map (DHCP leases via mktxp, router ARP / bridge tables, the inventory)  -> netmap.load()
  - the passive discovery agent (mDNS / SSDP, `discovery` profile)                  -> data/discovery/passive.json
  - the last nmap scan's open ports                                                    -> security.services()
  - manual category overrides                                                          -> data/discovery/overrides.json

The first run only records a baseline: no alert storm for a network that was there before NetOps. After that,
a MAC that was never seen before pushes one ntfy alert (unless alerts are off: DISCOVERY_NEW_DEVICE_ALERTS).
"""
import asyncio
import json
import logging
import os
import re
import time

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import alerts, classify, features, netmap, oui, security, settings

log = logging.getLogger("netops.discovered")

DIR = settings.DATA_DIR / "discovery"
PASSIVE = DIR / "passive.json"
SEEN = DIR / "seen.json"
OVERRIDES = DIR / "overrides.json"
DEVICES = DIR / "devices.json"
INTERVAL = int(os.environ.get("DISCOVERY_REFRESH_SECONDS", "300"))
NEW_DEVICE_ALERTS = os.environ.get("DISCOVERY_NEW_DEVICE_ALERTS", "true").lower() != "false"
PASSIVE_STALE = 15 * 60          # agent output older than this: reported as stale
MAP_MAX_AGE = 10 * 60            # rebuild the network map ourselves when it is older than this
_MAC = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")


def _read(path, default):
    try:
        return json.loads(path.read_text()) if path.is_file() else default
    except (OSError, ValueError) as e:
        log.warning("could not read %s: %s", path, e)
        return default


def _write(path, data) -> None:
    DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    os.replace(tmp, path)


def norm_mac(mac) -> str:
    m = re.sub(r"[^0-9A-Fa-f]", "", str(mac or "")).upper()
    return ":".join(m[i:i + 2] for i in range(0, 12, 2)) if len(m) == 12 else ""


def key_for(mac: str, ip: str) -> str:
    return norm_mac(mac) or ("ip:" + ip)


def merge(nodes: list[dict], passive: dict, services: list[dict], overrides: dict, seen: dict) -> list[dict]:
    """Pure merge + classification; unit-tested."""
    ports_by_ip: dict[str, set[int]] = {}
    for s in services:
        if s.get("host") and str(s.get("port", "")).isdigit():
            ports_by_ip.setdefault(s["host"], set()).add(int(s["port"]))
    hosts = (passive or {}).get("hosts") or {}

    rows: dict[str, dict] = {}
    for n in nodes:
        if n.get("category") not in ("device", "unknown", "router") or not n.get("ip"):
            continue
        mac = norm_mac(n.get("mac"))
        k = key_for(mac, n["ip"])
        name = n.get("name") or n["ip"]
        rows[k] = {"key": k, "ip": n["ip"], "mac": mac, "name": name,
                   "hostname": name if name != n["ip"] else "", "device_id": n.get("device_id"),
                   "known": bool(n.get("known")) or n.get("category") == "router",
                   "inventory_type": "mikrotik" if n.get("category") == "router" else n.get("type"),
                   "status": n.get("status"), "port": n.get("port")}
    by_ip = {r["ip"]: r for r in rows.values()}
    for ip, h in hosts.items():                      # hosts only the agent saw (static IPs, other subnets)
        if ip not in by_ip:
            k = key_for("", ip)
            rows[k] = by_ip[ip] = {"key": k, "ip": ip, "mac": "", "name": (h.get("mdns") or {}).get("hostname") or ip,
                                   "hostname": (h.get("mdns") or {}).get("hostname") or "", "device_id": None,
                                   "known": False, "inventory_type": None, "status": None, "port": None}

    out = []
    for r in rows.values():
        h = hosts.get(r["ip"]) or {}
        mdns, ssdp = h.get("mdns") or {}, h.get("ssdp") or {}
        random_mac = oui.is_random(r["mac"]) if r["mac"] else False
        vendor = oui.vendor(r["mac"]) if r["mac"] else ""
        ports = sorted(ports_by_ip.get(r["ip"], ()))
        facts = {"mac": r["mac"], "vendor": vendor, "random_mac": random_mac, "hostname": r["hostname"],
                 "mdns": mdns, "ssdp": ssdp, "ports": ports, "inventory_type": r["inventory_type"]}
        c = classify.classify(facts, overrides.get(r["key"]))
        first = (seen.get(r["key"]) or {}).get("first_seen")
        name = r["name"]
        if name == r["ip"]:                          # no host name: make the row readable
            name = ssdp.get("friendly_name") or mdns.get("hostname") or c["label"] or vendor or r["ip"]
        out.append({**{k: v for k, v in r.items() if k != "inventory_type"}, "name": name,
                    "vendor": "Private MAC (randomized)" if random_mac else vendor, "random_mac": random_mac,
                    "ports": ports, "mdns_services": mdns.get("services") or [],
                    "ssdp_type": ssdp.get("device_type") or "", "first_seen": first,
                    "passive_seen": h.get("last_seen"), **c})
    order = {"unknown": 0, "none": 0, "low": 1, "medium": 2, "high": 3, "manual": 4}
    out.sort(key=lambda d: (d["known"], order.get(d["confidence"], 0), d["name"].lower()))
    return out


def new_devices(rows: list[dict], seen: dict, now: float) -> tuple[list[dict], dict]:
    """Update the seen map; return rows never seen before (empty on the very first run = baseline)."""
    baseline = not seen
    fresh = []
    for r in rows:
        s = seen.get(r["key"])
        if s is None:
            seen[r["key"]] = {"first_seen": now, "last_seen": now, "ip": r["ip"], "name": r["name"]}
            r["first_seen"] = now
            if not baseline and not r["known"]:
                fresh.append(r)
        else:
            s.update(last_seen=now, ip=r["ip"], name=r["name"])
    return fresh, seen


def _alert_text(r: dict) -> tuple[str, str]:
    what = r["label"] or (r["category_label"] if r["category"] != "unknown" else "") or r["vendor"] or "Unknown device"
    title = "New device: %s" % what
    lines = ["%s · %s" % (r["name"], r["ip"])]
    if r["mac"]:
        lines.append("MAC %s%s" % (r["mac"], " (randomized — maybe a known phone with a new address)" if r["random_mac"] else ""))
    if r["vendor"] and not r["random_mac"]:
        lines.append("Vendor: " + r["vendor"])
    if r["reasons"]:
        lines.append("Why %s: %s" % (r["category_label"].lower(), "; ".join(r["reasons"][:2])))
    return title, "\n".join(lines)


STATUS: dict = {"time": None, "error": None, "count": 0, "new": 0}


async def refresh() -> list[dict]:
    now = time.time()
    seen = _read(SEEN, {})
    graph = netmap.load()
    if now - (graph.get("time") or 0) > MAP_MAX_AGE:   # the map's own loop is off or hasn't run lately
        graph = await netmap.build()
    rows = merge(graph.get("nodes", []), _read(PASSIVE, {}), security.services().get("services", []),
                 _read(OVERRIDES, {}), seen)
    fresh, seen = new_devices(rows, seen, now)
    _write(SEEN, seen)
    _write(DEVICES, {"time": now, "devices": rows})
    STATUS.update(time=now, error=None, count=len(rows), new=len(fresh))
    if NEW_DEVICE_ALERTS:
        for r in fresh[:5]:                          # a burst (new subnet, reset router) shouldn't flood the phone
            title, msg = _alert_text(r)
            await alerts.notify(title, msg, "warning", actions=[("view", "Open devices", security.PUBLIC_URL + "/devices")])
        if len(fresh) > 5:
            await alerts.notify("%d more new devices" % (len(fresh) - 5), "See Devices → Discovered.", "warning")
    return rows


def load() -> dict:
    data = _read(DEVICES, {"time": None, "devices": []})
    p = _read(PASSIVE, {})
    agent = p.get("agent") or {}
    data["agent"] = {"running": bool(p) and time.time() - (p.get("time") or 0) < PASSIVE_STALE,
                     "last_write": p.get("time"), "mdns": agent.get("mdns"), "ssdp": agent.get("ssdp"),
                     "errors": agent.get("errors") or [], "hosts": len(p.get("hosts") or {})}
    data["oui"] = oui.status()
    data["status"] = dict(STATUS)
    data["categories"] = classify.CATEGORIES
    return data


def set_override(key: str, category: str | None) -> None:
    if not (_MAC.match(key) or key.startswith("ip:")):
        raise ValueError("bad device key")
    if category is not None and category not in classify.CATEGORIES:
        raise ValueError("unknown category")
    ov = _read(OVERRIDES, {})
    if category is None:
        ov.pop(key, None)
    else:
        ov[key] = category
    _write(OVERRIDES, ov)


async def scheduler():
    await asyncio.sleep(60)                          # let the network map build first
    while True:
        if features.enabled("discovery"):
            try:
                await refresh()
            except Exception as e:                   # noqa: BLE001 — keep the loop alive
                STATUS["error"] = str(e)
                log.warning("discovery refresh failed: %s", e)
        await asyncio.sleep(INTERVAL)


# ---------------------------------------------------------------- API (writes: admin + X-NetOps, see main.guard)

router = APIRouter(prefix="/api/discovery")
_job: dict = {"task": None}


@router.get("/devices")
async def api_devices():
    return load()


@router.post("/refresh")
async def api_refresh():
    t = _job["task"]
    if t is None or t.done():
        _job["task"] = asyncio.create_task(refresh())
    return {"started": True}


@router.post("/oui/refresh")
async def api_oui_refresh():
    return await oui.refresh()


class Override(BaseModel):
    category: str | None = None


@router.put("/devices/{key}/category")
async def api_override(key: str, body: Override):
    try:
        set_override(key, body.category)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    await refresh()
    return {"ok": True}
