"""Device classification rules (pure logic). Run from backend/: python3 tests/test_classify.py (stdlib only)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app.classify import CATEGORIES, classify  # noqa: E402

ok = 0


def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1


def c(**facts):
    return classify(facts)


# nothing known
r = c()
check("empty is unknown", r["category"] == "unknown" and r["confidence"] == "none" and r["reasons"] == [])

# Apple TV over AirPlay + companion link
r = c(vendor="Apple, Inc.", mdns={"services": ["_airplay._tcp.local", "_companion-link._tcp"],
                                 "txt": {"model": "AppleTV14,1"}})
check("apple tv category", r["category"] == "tv" and r["label"] == "Apple TV")
check("apple tv model", r["model"] == "AppleTV14,1")
check("apple tv confident", r["confidence"] == "high")

# iPhone: companion link rpMd, random MAC, lockdown port
r = c(random_mac=True, mdns={"services": ["_companion-link._tcp"], "txt": {"rpMd": "iPhone16,2"}}, ports=[62078])
check("iphone", r["category"] == "phone" and r["label"] == "iPhone" and r["confidence"] == "high")

# iPad by host name only
r = c(hostname="Annas-iPad")
check("ipad by name", r["category"] == "tablet" and r["confidence"] in ("medium", "low"))

# HomePod
r = c(mdns={"services": ["_airplay._tcp", "_raop._tcp"], "txt": {"model": "AudioAccessory5,1"}})
check("homepod", r["category"] == "speaker" and r["label"] == "HomePod")

# Sonos: mDNS + UPnP zone player + vendor + port
r = c(vendor="Sonos, Inc.", mdns={"services": ["_sonos._tcp"]}, ssdp={"device_type": "urn:schemas-upnp-org:device:ZonePlayer:1"},
      ports=[1400])
check("sonos", r["category"] == "speaker" and r["label"] == "Sonos speaker" and r["confidence"] == "high")

# Smart TV with AirPlay and HomeKit (not a HomeKit plug)
r = c(vendor="LG Innotek", mdns={"services": ["_airplay._tcp", "_hap._tcp"]})
check("airplay+homekit tv", r["category"] == "tv")
check("plain homekit stays smart-home", c(mdns={"services": ["_hap._tcp"]})["category"] == "smart-home")

# Chromecast vs Nest Mini: same service, model decides
r = c(mdns={"services": ["_googlecast._tcp"], "txt": {"md": "Chromecast"}})
check("chromecast is tv", r["category"] == "tv" and r["model"] == "Chromecast")
r = c(mdns={"services": ["_googlecast._tcp"], "txt": {"md": "Google Nest Mini"}})
check("nest mini is speaker", r["category"] == "speaker")

# Printer: IPP + port + model from ty
r = c(vendor="Brother Industries, Ltd.", mdns={"services": ["_ipp._tcp", "_uscan._tcp"], "txt": {"ty": "Brother HL-L2350DW"}},
      ports=[631, 9100])
check("printer", r["category"] == "printer" and r["model"] == "Brother HL-L2350DW" and r["confidence"] == "high")

# NAS: Synology via UPnP server header and ports
r = c(ssdp={"server": "Synology/DSM/192.168.1.20", "model": "DS920+"}, ports=[445, 5000, 5001])
check("synology", r["category"] == "nas" and r["label"] == "Synology NAS")

# Router: UPnP IGD + inventory type
r = c(ssdp={"device_type": "urn:schemas-upnp-org:device:InternetGatewayDevice:2"}, inventory_type="mikrotik")
check("router", r["category"] == "network" and r["confidence"] == "high")

# Camera by RTSP + vendor
r = c(vendor="Hangzhou Hikvision Digital Technology", ports=[554, 80])
check("camera", r["category"] == "camera")

# ESPHome / Shelly
check("esphome", c(mdns={"services": ["_esphomelib._tcp"]})["category"] == "iot")
check("shelly by vendor", c(vendor="Allterco Robotics EOOD")["label"] == "Shelly device")

# Consoles
check("xbox upnp", c(ssdp={"model": "Xbox Series X"})["category"] == "console")
check("playstation by name", c(hostname="PS5-123")["category"] == "console")

# Windows PC by ports and default name
r = c(hostname="DESKTOP-4F2K9QX", ports=[135, 139, 445, 3389], vendor="Intel Corporate")
check("windows pc", r["category"] == "computer" and r["confidence"] == "high")

# a network switch called "switch" must not become a Nintendo
check("'switch' alone is not a console", c(hostname="core-switch")["category"] != "console")

# generic hints follow the leading personal device
r = c(hostname="iPad", random_mac=True, mdns={"services": ["_companion-link._tcp"]})
check("ipad with random mac is a confident tablet", r["category"] == "tablet" and r["confidence"] in ("high", "medium"))
check("robot vacuum not a phone", c(hostname="xiaomi_vacuum_a1b2")["category"] == "iot")
r = c(mdns={"services": ["_airplay._tcp", "_raop._tcp", "_companion-link._tcp"]})
check("mac without model is a computer", r["category"] == "computer")
check("apple tv with model still tv", c(mdns={"services": ["_airplay._tcp", "_raop._tcp", "_companion-link._tcp"],
                                              "txt": {"model": "AppleTV11,1"}})["category"] == "tv")

# weak evidence stays low
r = c(vendor="Apple, Inc.")
check("apple vendor alone is low", r["confidence"] == "low")
r = c(random_mac=True)
check("random mac alone is low phone", r["category"] == "phone" and r["confidence"] == "low")

# conflicting evidence lowers confidence
r = c(hostname="living-room-tv", ports=[9100])
check("conflict not high", r["confidence"] != "high")

# override wins and keeps a trail
r = classify({"hostname": "iphone"}, override="tv")
check("override wins", r["category"] == "tv" and r["confidence"] == "manual" and r["reasons"][0] == "set by hand")
r = classify({}, override="nonsense")
check("bad override -> unknown", r["category"] == "unknown")

# robustness
r = c(mdns={"services": None, "txt": None}, ssdp={"types": None}, ports=["x", None, "22"], hostname=None)
check("junk input tolerated", r["category"] in CATEGORIES)
check("every category has a label", all(CATEGORIES[k] for k in CATEGORIES))

print("classify: %d checks passed" % ok)
