"""Merge, classification and new-device logic of discovered.py. Needs the backend's dependencies (FastAPI), so run:
  docker compose exec -T backend python - < backend/tests/test_discovered.py"""
import os
import sys
import tempfile

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..") if "__file__" in globals() else "/srv")

from app import discovered as d  # noqa: E402

ok = 0


def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1


check("norm mac", d.norm_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF" and d.norm_mac("nope") == "")
check("key by mac or ip", d.key_for("aabbccddeeff", "192.168.1.5") == "AA:BB:CC:DD:EE:FF"
      and d.key_for("", "192.168.1.5") == "ip:192.168.1.5")

nodes = [
    {"id": "router", "category": "router", "name": "Router", "ip": "192.168.1.1"},
    {"id": "internet", "category": "internet", "name": "Internet"},
    {"id": "port:ether2", "category": "port", "name": "ether2"},
    {"id": "nas", "category": "device", "name": "Storage", "ip": "192.168.1.20", "mac": "00:11:32:00:00:01",
     "type": "generic", "known": True, "device_id": "nas", "status": "up"},
    {"id": "lease:192.168.1.50", "category": "unknown", "name": "192.168.1.50", "ip": "192.168.1.50",
     "mac": "da:00:00:00:00:01", "known": False},
    {"id": "lease:192.168.1.60", "category": "unknown", "name": "Living-Room", "ip": "192.168.1.60",
     "mac": "00:00:0c:00:00:02", "known": False},
]
passive = {"hosts": {
    "192.168.1.50": {"last_seen": 1, "mdns": {"hostname": "phone", "services": ["_companion-link._tcp"],
                                             "txt": {"rpMd": "iPhone15,3"}}},
    "192.168.1.60": {"last_seen": 1, "ssdp": {"device_type": "urn:schemas-upnp-org:device:ZonePlayer:1",
                                             "friendly_name": "Living Room"}},
    "192.168.1.99": {"last_seen": 1, "mdns": {"hostname": "printer-upstairs", "services": ["_ipp._tcp"]}},
}}
services = [{"host": "192.168.1.20", "port": 445}, {"host": "192.168.1.20", "port": 5000}, {"host": "x", "port": "bad"}]

rows = d.merge(nodes, passive, services, {}, {})
by_ip = {r["ip"]: r for r in rows}
check("only devices and router, no ports/internet", set(by_ip) == {"192.168.1.1", "192.168.1.20", "192.168.1.50",
                                                                  "192.168.1.60", "192.168.1.99"})
check("router is network gear", by_ip["192.168.1.1"]["category"] == "network" and by_ip["192.168.1.1"]["known"])
check("random mac row", by_ip["192.168.1.50"]["random_mac"] and by_ip["192.168.1.50"]["vendor"] == "Private MAC (randomized)")
check("iphone via passive", by_ip["192.168.1.50"]["category"] == "phone" and by_ip["192.168.1.50"]["label"] == "iPhone")
check("ip-only name replaced", by_ip["192.168.1.50"]["name"] == "phone")
check("sonos via ssdp", by_ip["192.168.1.60"]["category"] == "speaker")
check("agent-only host added", by_ip["192.168.1.99"]["key"] == "ip:192.168.1.99"
      and by_ip["192.168.1.99"]["category"] == "printer")
check("ports attached", by_ip["192.168.1.20"]["ports"] == [445, 5000])
check("unknown first", rows[0]["known"] is False)

# overrides
rows2 = d.merge(nodes, passive, services, {"AA:00:00:00:00:00": "tv", by_ip["192.168.1.60"]["key"]: "tv"}, {})
check("override applied", {r["ip"]: r for r in rows2}["192.168.1.60"]["category"] == "tv")

# new devices: first run is a baseline, afterwards only unknown new keys alert
fresh, seen = d.new_devices(rows, {}, 100.0)
check("baseline: no alerts", fresh == [] and len(seen) == len(rows))
nodes.append({"id": "lease:192.168.1.70", "category": "unknown", "name": "esp-kitchen", "ip": "192.168.1.70",
              "mac": "00:00:0c:00:00:03", "known": False})
nodes.append({"id": "tv", "category": "device", "name": "TV", "ip": "192.168.1.80", "mac": "00:00:0c:00:00:04",
              "known": True, "device_id": "tv"})
fresh, seen = d.new_devices(d.merge(nodes, passive, services, {}, seen), seen, 200.0)
check("new unknown device alerts", [r["ip"] for r in fresh] == ["192.168.1.70"])
check("known inventory device doesn't alert", "00:00:0C:00:00:04" in seen)
check("seen updated", seen["00:00:0C:00:00:03"]["first_seen"] == 200.0 and seen["00:00:0C:00:00:02"]["last_seen"] == 200.0)
fresh, _ = d.new_devices(d.merge(nodes, passive, services, {}, seen), seen, 300.0)
check("no repeat alert", fresh == [])

title, msg = d._alert_text(next(r for r in d.merge(nodes, passive, services, {}, seen) if r["ip"] == "192.168.1.50"))
check("alert mentions randomized MAC", "randomized" in msg and title.startswith("New device: "))

# overrides validation and persistence
d.set_override("AA:BB:CC:DD:EE:FF", "printer")
check("override stored", d._read(d.OVERRIDES, {})["AA:BB:CC:DD:EE:FF"] == "printer")
d.set_override("AA:BB:CC:DD:EE:FF", None)
check("override cleared", "AA:BB:CC:DD:EE:FF" not in d._read(d.OVERRIDES, {}))
for bad_key, bad_cat in (("../etc", "tv"), ("AA:BB", "tv"), ("AA:BB:CC:DD:EE:FF", "toaster")):
    try:
        d.set_override(bad_key, bad_cat)
        check("rejects %s/%s" % (bad_key, bad_cat), False)
    except ValueError:
        check("rejects %s/%s" % (bad_key, bad_cat), True)

# load() tolerates missing agent output
data = d.load()
check("load shape", {"devices", "agent", "oui", "status", "categories"} <= set(data) and data["agent"]["running"] is False)

print("discovered: %d checks passed" % ok)
