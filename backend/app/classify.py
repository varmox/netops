"""Device classification: what kind of thing is this? Pure logic, no I/O.

Every source adds weighted votes for a category, with a reason a person can check:

  - mDNS service types and TXT records (the strongest signal: devices say what they are)
  - SSDP / UPnP device descriptions
  - open ports from the last nmap scan
  - the DHCP / mDNS host name
  - the MAC vendor (weak on its own: Apple makes phones, laptops and TVs), and randomized MACs
  - the inventory type, for devices you entered yourself

The category with the most weight wins. Confidence comes from the winning weight and from how far it is ahead
of the runner-up. A manual override always wins.
"""
import re

CATEGORIES = {
    "phone": "Phone", "tablet": "Tablet", "computer": "Computer", "server": "Server", "nas": "NAS",
    "tv": "TV / streaming", "speaker": "Speaker", "camera": "Camera", "printer": "Printer",
    "network": "Network gear", "smart-home": "Smart home", "iot": "IoT device", "console": "Game console",
    "wearable": "Wearable", "unknown": "Unknown",
}

# mDNS service type -> (category, weight, label or None, reason)
MDNS = {
    "_googlecast._tcp": ("tv", 4, "Google Cast device", "Google Cast"),
    "_androidtvremote2._tcp": ("tv", 7, "Android TV", "Android TV remote service"),
    "_androidtvremote._tcp": ("tv", 7, "Android TV", "Android TV remote service"),
    "_airplay._tcp": ("tv", 2, None, "AirPlay receiver"),
    "_raop._tcp": ("speaker", 2, None, "AirPlay audio"),
    "_apple-mobdev2._tcp": ("phone", 4, None, "Apple mobile device sync"),
    "_hap._tcp": ("smart-home", 5, "HomeKit accessory", "HomeKit accessory"),
    "_hap._udp": ("smart-home", 5, "HomeKit accessory", "HomeKit accessory (Thread)"),
    "_matter._tcp": ("smart-home", 5, "Matter device", "Matter"),
    "_matterc._udp": ("smart-home", 5, "Matter device", "Matter (commissioning)"),
    "_hue._tcp": ("smart-home", 7, "Philips Hue bridge", "Hue bridge"),
    "_home-assistant._tcp": ("server", 6, "Home Assistant", "Home Assistant"),
    "_ipp._tcp": ("printer", 7, None, "IPP printing"),
    "_ipps._tcp": ("printer", 7, None, "IPP printing"),
    "_printer._tcp": ("printer", 7, None, "LPD printing"),
    "_pdl-datastream._tcp": ("printer", 7, None, "raw printing"),
    "_uscan._tcp": ("printer", 4, None, "network scanner"),
    "_scanner._tcp": ("printer", 4, None, "network scanner"),
    "_smb._tcp": ("nas", 2, None, "SMB file sharing"),
    "_afpovertcp._tcp": ("nas", 2, None, "AFP file sharing"),
    "_adisk._tcp": ("nas", 3, None, "Time Machine disk"),
    "_nfs._tcp": ("nas", 3, None, "NFS"),
    "_workstation._tcp": ("computer", 3, None, "workstation (Avahi)"),
    "_rfb._tcp": ("computer", 2, None, "screen sharing (VNC)"),
    "_ssh._tcp": ("server", 1, None, "SSH"),
    "_sftp-ssh._tcp": ("server", 1, None, "SFTP"),
    "_spotify-connect._tcp": ("speaker", 3, None, "Spotify Connect"),
    "_sonos._tcp": ("speaker", 7, "Sonos speaker", "Sonos"),
    "_amzn-wplay._tcp": ("tv", 3, "Amazon Fire TV", "Amazon Fire TV"),
    "_amzn-alexa._tcp": ("speaker", 4, "Amazon Echo", "Alexa"),
    "_nvstream._tcp": ("computer", 2, None, "NVIDIA GameStream"),
    "_axis-video._tcp": ("camera", 6, "Axis camera", "Axis video"),
    "_rtsp._tcp": ("camera", 3, None, "RTSP stream"),
    "_esphomelib._tcp": ("iot", 6, "ESPHome device", "ESPHome"),
    "_shelly._tcp": ("iot", 6, "Shelly device", "Shelly"),
    "_elg._tcp": ("iot", 4, "Elgato device", "Elgato"),
    "_plexmediasvr._tcp": ("server", 4, "Plex server", "Plex"),
}

# Apple model identifiers (AirPlay "model", companion-link "rpMd", device-info "model").
APPLE_MODELS = [
    (r"^iphone", "phone", 8, "iPhone"), (r"^ipad", "tablet", 8, "iPad"), (r"^watch", "wearable", 8, "Apple Watch"),
    (r"^appletv", "tv", 8, "Apple TV"), (r"^audioaccessory", "speaker", 8, "HomePod"),
    (r"^(macbook|imac|macmini|macpro|mac\d|macstudio)", "computer", 8, "Mac"),
]

# SSDP: (field, regex, category, weight, label, reason); fields: device_type, types, server, manufacturer,
# model, friendly_name (types is the joined ST/NT list).
SSDP = [
    ("device_type", r"internetgatewaydevice|wandevice", "network", 7, None, "UPnP internet gateway"),
    ("device_type", r"zoneplayer", "speaker", 8, "Sonos speaker", "Sonos zone player"),
    ("device_type", r"mediarenderer", "tv", 3, None, "UPnP media renderer"),
    ("device_type", r"mediaserver", "nas", 3, None, "UPnP media server"),
    ("device_type", r"printer", "printer", 6, None, "UPnP printer"),
    ("device_type", r"(networkcamera|digitalsecuritycamera)", "camera", 7, None, "UPnP camera"),
    ("types", r"dial-multiscreen-org", "tv", 5, None, "DIAL (cast target)"),
    ("types", r"roku", "tv", 8, "Roku", "Roku"),
    ("server", r"roku", "tv", 8, "Roku", "Roku"),
    ("server", r"webos", "tv", 6, "LG TV", "webOS"),
    ("server", r"tizen", "tv", 6, "Samsung TV", "Tizen"),
    ("server", r"synology", "nas", 6, "Synology NAS", "Synology"),
    ("server", r"qnap", "nas", 6, "QNAP NAS", "QNAP"),
    ("friendly_name", r"\[tv\]|smart ?tv|bravia", "tv", 6, None, "TV name"),
    ("model", r"xbox", "console", 8, "Xbox", "Xbox"),
    ("model", r"playstation", "console", 8, "PlayStation", "PlayStation"),
    ("model", r"^ds\d|diskstation", "nas", 6, "Synology NAS", "DiskStation model"),
    ("manufacturer", r"signify|philips lighting", "smart-home", 6, "Philips Hue bridge", "Philips Hue"),
]

# Vendor substring (lower-case) -> (category, weight, label or None)
VENDORS = [
    ("sonos", "speaker", 5, "Sonos speaker"), ("bose", "speaker", 5, None), ("denon", "speaker", 4, None),
    ("marantz", "speaker", 4, None), ("yamaha", "speaker", 3, None), ("roku", "tv", 5, "Roku"),
    ("signify", "smart-home", 5, None), ("philips hue", "smart-home", 5, None), ("philips lighting", "smart-home", 5, None),
    ("nest labs", "smart-home", 4, None), ("ring ", "camera", 4, None), ("hikvision", "camera", 6, None),
    ("dahua", "camera", 6, None), ("reolink", "camera", 6, None), ("axis communications", "camera", 6, None),
    ("espressif", "iot", 4, None), ("tuya", "iot", 4, None), ("allterco", "iot", 5, "Shelly device"),
    ("shelly", "iot", 5, "Shelly device"), ("raspberry pi", "computer", 3, "Raspberry Pi"),
    ("synology", "nas", 5, "Synology NAS"), ("qnap", "nas", 5, "QNAP NAS"),
    ("nintendo", "console", 5, "Nintendo console"), ("sony interactive", "console", 5, "PlayStation"),
    ("valve", "console", 3, None),
    ("hewlett packard", "printer", 2, None), ("brother", "printer", 4, None), ("canon", "printer", 3, None),
    ("seiko epson", "printer", 4, None), ("kyocera", "printer", 4, None), ("lexmark", "printer", 4, None),
    ("xerox", "printer", 4, None),
    ("mikrotik", "network", 4, None), ("routerboard", "network", 4, None), ("ubiquiti", "network", 3, None),
    ("tp-link", "network", 2, None), ("netgear", "network", 2, None), ("zyxel", "network", 3, None),
    ("avm", "network", 3, None), ("cisco", "network", 3, None), ("juniper", "network", 3, None),
    ("aruba", "network", 3, None), ("amazon", "speaker", 2, None), ("google", "speaker", 1, None),
    ("samsung", "tv", 1, None), ("lg electronics", "tv", 2, None),
    ("intel", "computer", 2, None), ("realtek", "computer", 1, None), ("dell", "computer", 2, None),
    ("lenovo", "computer", 2, None), ("asustek", "computer", 2, None), ("micro-star", "computer", 2, None),
    ("gigabyte", "computer", 2, None), ("apple", "phone", 1, None),
]

# Host name regex (lower-case) -> (category, weight, label or None)
HOSTNAMES = [
    (r"vacuum|roborock|roomba|dreame|deebot", "iot", 8, "Robot vacuum"),
    (r"iphone", "phone", 6, "iPhone"), (r"ipad", "tablet", 6, "iPad"),
    (r"android|galaxy|pixel|oneplus|redmi|xiaomi|huawei|oppo|motorola|moto-", "phone", 5, None),
    (r"macbook|imac|mac-?mini|mac-?studio|^desktop-|^laptop-|thinkpad|surface", "computer", 5, None),
    (r"apple-?tv", "tv", 6, "Apple TV"), (r"chromecast", "tv", 6, "Chromecast"),
    (r"homepod", "speaker", 6, "HomePod"), (r"sonos", "speaker", 5, "Sonos speaker"),
    (r"(^|[-_])echo|alexa", "speaker", 4, "Amazon Echo"),
    (r"printer|^brn|^brw|^hp[0-9a-f]{6}|^epson|^canon", "printer", 5, None),
    (r"(^|[-_])nas([-_\d]|$)|diskstation|synology|qnap|truenas|unraid", "nas", 5, None),
    (r"raspberrypi|^pi[-\d]", "computer", 4, "Raspberry Pi"),
    (r"^esp[-_]|esp32|esp8266|tasmota|shelly", "iot", 5, None),
    (r"xbox", "console", 6, "Xbox"), (r"playstation|^ps[345]([-_]|$)", "console", 6, "PlayStation"),
    (r"nintendo", "console", 6, "Nintendo Switch"),
    (r"(^|[-_])(cam|ipcam|camera)([-_\d]|$)|reolink|hikvision", "camera", 4, None),
    (r"(^|[-_])tv([-_\d]|$)|bravia|lgwebos|webos|tizen|samsung-?tv|firetv|fire-tv", "tv", 4, None),
    (r"watch", "wearable", 4, None),
]

# Open TCP port -> (category, weight, reason)
PORTS = {
    62078: ("phone", 6, "iPhone/iPad sync port 62078"), 9100: ("printer", 5, "raw print port 9100"),
    631: ("printer", 4, "IPP port 631"), 515: ("printer", 4, "LPD port 515"), 554: ("camera", 4, "RTSP port 554"),
    8009: ("tv", 3, "Cast port 8009"), 8008: ("tv", 2, "Cast port 8008"), 1400: ("speaker", 5, "Sonos port 1400"),
    8123: ("smart-home", 5, "Home Assistant port 8123"), 32400: ("server", 3, "Plex port 32400"),
    9295: ("console", 5, "PlayStation Remote Play port"), 3074: ("console", 4, "Xbox Live port 3074"),
    3389: ("computer", 3, "Remote Desktop port 3389"), 548: ("nas", 2, "AFP port 548"),
    5000: ("nas", 1, "port 5000"), 5001: ("nas", 1, "port 5001"), 53: ("network", 2, "DNS server"),
}

INVENTORY_TYPES = {"mikrotik": ("network", 10), "zyxel": ("network", 10), "linux": ("server", 3),
                   "windows": ("computer", 5), "opnsense": ("network", 10), "unifi": ("network", 10)}


def _norm_services(services) -> list[str]:
    out = []
    for s in services or []:
        s = str(s).lower().strip(".")
        if s.endswith(".local"):
            s = s[: -len(".local")]
        out.append(s)
    return out


class _Votes:
    def __init__(self):
        self.score: dict[str, int] = {}
        self.reasons: dict[str, list[tuple[int, str]]] = {}
        self.labels: dict[str, tuple[int, str]] = {}
        self.hints: list[tuple[int, str]] = []

    def hint(self, weight: int, reason: str) -> None:
        """Evidence for "some personal device" (phone, tablet, laptop, watch) without saying which one."""
        self.hints.append((weight, reason))

    def settle_hints(self) -> None:
        personal = [c for c in ("phone", "tablet", "computer", "wearable") if c in self.score]
        target = max(personal, key=lambda c: self.score[c]) if personal else "phone"
        for w, reason in self.hints:
            self.add(target, w, reason)

    def add(self, cat: str, weight: int, reason: str, label: str | None = None) -> None:
        self.score[cat] = self.score.get(cat, 0) + weight
        self.reasons.setdefault(cat, []).append((weight, reason))
        if label and weight > self.labels.get(cat, (0, ""))[0]:
            self.labels[cat] = (weight, label)


def classify(facts: dict, override: str | None = None) -> dict:
    """facts: mac, vendor, random_mac, hostname(s), mdns {services, txt}, ssdp {...}, ports [int], inventory_type.

    Returns {category, category_label, label, model, confidence: high|medium|low|manual|none, score, reasons}.
    """
    v = _Votes()
    model = ""

    # --- mDNS
    mdns = facts.get("mdns") or {}
    txt = {str(k).lower(): str(val) for k, val in (mdns.get("txt") or {}).items()}
    for svc in _norm_services(mdns.get("services")):
        rule = MDNS.get(svc)
        if rule:
            cat, w, label, reason = rule
            v.add(cat, w, "mDNS: " + reason, label)
    svcs = set(_norm_services(mdns.get("services")))
    if "_companion-link._tcp" in svcs:
        v.hint(2, "mDNS: Apple companion link")
    if {"_airplay._tcp", "_raop._tcp", "_companion-link._tcp"} <= svcs and not (txt.get("model") or txt.get("rpmd")):
        v.add("computer", 3, "mDNS: AirPlay + AirPlay audio + companion link (a Mac)")
    if "_airplay._tcp" in svcs and svcs & {"_hap._tcp", "_hap._udp"} and "_companion-link._tcp" not in svcs:
        v.add("tv", 4, "mDNS: AirPlay + HomeKit (smart TVs advertise both)")
    apple_model = txt.get("rpmd") or txt.get("model") or txt.get("am") or ""
    for pat, cat, w, label in APPLE_MODELS:
        if apple_model and re.search(pat, apple_model.lower()):
            v.add(cat, w, "mDNS: Apple model %s" % apple_model, label)
            model = model or apple_model
            break
    md = txt.get("md") or ""                       # Google Cast model name
    if md:
        model = model or md
        if re.search(r"nest (mini|audio|hub)|home (mini|max)|google home|speaker", md.lower()):
            v.add("speaker" if "hub" not in md.lower() else "smart-home", 6, "mDNS: Cast model %s" % md, md)
        elif "chromecast" in md.lower() or "google tv" in md.lower():
            v.add("tv", 5, "mDNS: Cast model %s" % md, md)
    ty = txt.get("ty") or txt.get("usb_mdl") or txt.get("product") or ""
    if ty and any(s in _norm_services(mdns.get("services")) for s in ("_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp")):
        model = model or ty.strip("()")

    # --- SSDP / UPnP
    ssdp = facts.get("ssdp") or {}
    fields = {
        "device_type": str(ssdp.get("device_type") or ""), "types": " ".join(ssdp.get("types") or []),
        "server": str(ssdp.get("server") or ""), "manufacturer": str(ssdp.get("manufacturer") or ""),
        "model": str(ssdp.get("model") or ""), "friendly_name": str(ssdp.get("friendly_name") or ""),
    }
    for field, pat, cat, w, label, reason in SSDP:
        if fields[field] and re.search(pat, fields[field].lower()):
            v.add(cat, w, "UPnP: " + reason, label)
    if fields["model"]:
        model = model or fields["model"]

    # --- ports
    for port in sorted({int(p) for p in facts.get("ports") or [] if str(p).isdigit()}):
        rule = PORTS.get(port)
        if rule:
            v.add(rule[0], rule[1], "open " + rule[2])
    ports = {int(p) for p in facts.get("ports") or [] if str(p).isdigit()}
    if {135, 445} <= ports or {139, 445} <= ports:
        v.add("computer", 3, "Windows file sharing ports")
    if 445 in ports and (5000 in ports or 5001 in ports):
        v.add("nas", 4, "SMB plus NAS web ports")

    # --- host names
    names = [n for n in [facts.get("hostname"), mdns.get("hostname")] + list(facts.get("hostnames") or []) if n]
    seen_rules = set()
    for name in names:
        low = str(name).lower()
        for i, (pat, cat, w, label) in enumerate(HOSTNAMES):
            if i not in seen_rules and re.search(pat, low):
                seen_rules.add(i)
                v.add(cat, w, "name \"%s\"" % name, label)

    # --- vendor and MAC
    vendor = str(facts.get("vendor") or "")
    if vendor:
        low = vendor.lower()
        for sub, cat, w, label in VENDORS:
            if sub in low:
                v.add(cat, w, "vendor %s" % vendor, label)
                break
    if facts.get("random_mac"):
        v.hint(3, "randomized MAC (phones, tablets and laptops use these)")
    v.settle_hints()

    # --- inventory
    inv = facts.get("inventory_type")
    if inv in INVENTORY_TYPES:
        cat, w = INVENTORY_TYPES[inv]
        v.add(cat, w, "inventory type %s" % inv)

    reasons_all = sorted((r for rs in v.reasons.values() for r in rs), key=lambda r: -r[0])
    if override:
        cat = override if override in CATEGORIES else "unknown"
        return {"category": cat, "category_label": CATEGORIES[cat], "label": v.labels.get(cat, (0, ""))[1],
                "model": model, "confidence": "manual", "score": None,
                "reasons": ["set by hand"] + [r for _, r in reasons_all[:3]]}
    if not v.score:
        return {"category": "unknown", "category_label": CATEGORIES["unknown"], "label": "", "model": model,
                "confidence": "none", "score": 0, "reasons": []}

    ranked = sorted(v.score.items(), key=lambda kv: -kv[1])
    cat, top = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0
    lead = top - second
    confidence = "high" if top >= 7 and lead >= 3 else "medium" if top >= 4 and lead >= 2 else "low"
    reasons = [r for _, r in sorted(v.reasons[cat], key=lambda r: -r[0])]
    return {"category": cat, "category_label": CATEGORIES[cat], "label": v.labels.get(cat, (0, ""))[1],
            "model": model, "confidence": confidence, "score": top, "reasons": reasons[:5]}
