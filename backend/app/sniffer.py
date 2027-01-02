"""Passive and active LAN discovery agent (mDNS + SSDP). Standard library only.

Runs as its own container with host networking, because multicast does not reach Docker bridge networks:
  python -m app.sniffer

Listens for mDNS (UDP 5353) and SSDP (UDP 1900), sends periodic queries and M-SEARCH, fetches UPnP device
descriptions from private http:// LOCATION URLs on the packet's own source address, and writes the host
records to DISCOVERY_OUT (default /out/passive.json) atomically when something changed.

Only private IPv4 sources are recorded. Description fetches are limited to one URL per 24 h, 3 s, 64 KB,
no redirects, no DTDs or entities.
"""

import copy
import http.client
import ipaddress
import json
import logging
import os
import queue
import select
import signal
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from bisect import insort
from collections import deque
from datetime import datetime, timezone

log = logging.getLogger("sniffer")

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
SSDP_GROUP = "239.255.255.250"
SSDP_PORT = 1900
SERVICE_ENUM = "_services._dns-sd._udp.local"

MAX_PACKET = 9000
MAX_HOSTS = 2048
MAX_SERVICES = 64
MAX_TXT_KEYS = 32
MAX_NAMES = 16
MAX_TYPES = 16
MAX_VALUE = 100
MAX_QUERY_TYPES = 256
MAX_JUMPS = 16
MAX_FETCH_URLS = 4096
DESC_MAX = 64 * 1024
DESC_TIMEOUT = 3
DESC_TTL = 24 * 3600
PRUNE_AGE = 7 * 24 * 3600
WRITE_EVERY = 30
SEARCH_WINDOW = 3
ERRORS_KEEP = 10

TXT_KEYS = frozenset({"md", "model", "am", "rpMd", "ty", "fn", "mf", "manufacturer", "product",
                      "usb_MFG", "usb_MDL"})
QTYPE = {"A": 1, "PTR": 12, "TXT": 16, "AAAA": 28, "SRV": 33}
QTYPE_NAME = {value: key for key, value in QTYPE.items()}

MSEARCH = (b"M-SEARCH * HTTP/1.1\r\n"
           b"HOST: 239.255.255.250:1900\r\n"
           b"MAN: \"ssdp:discover\"\r\n"
           b"MX: 2\r\n"
           b"ST: ssdp:all\r\n\r\n")


# ---------------------------------------------------------------- helpers

def _clip(value, limit=MAX_VALUE):
    """Printable text only, whitespace trimmed, at most `limit` characters."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return text.strip()[:limit]


def _text(value, limit=MAX_VALUE):
    return _clip(value, limit) if isinstance(value, str) else ""


def _strings(value, cap):
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        text = _text(item)
        if text and text not in out:
            out.append(text)
        if len(out) >= cap:
            break
    return out


def _private_ipv4(ip):
    try:
        addr = ipaddress.IPv4Address(ip)
    except (ValueError, TypeError):
        return False
    return addr.is_private and not addr.is_loopback


def _iso(ts):
    """Timestamps in the output are unix seconds, like every other NetOps data file."""
    return int(ts)


def _from_iso(value):
    """Unix seconds; ISO-8601 strings from older files are still accepted."""
    if isinstance(value, (int, float)):
        return float(value)
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def _local_name(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _hostname(name):
    name = (name or "").rstrip(".")
    if name.lower().endswith(".local"):
        name = name[:-6]
    return _clip(name)


def _split_service(name):
    """('Living Room', '_airplay._tcp') for 'Living Room._airplay._tcp.local'; (..., None) if no service."""
    labels = (name or "").split(".")
    for i in range(len(labels) - 1):
        first, second = labels[i].lower(), labels[i + 1].lower()
        if len(first) > 1 and first.startswith("_") and second in ("_tcp", "_udp"):
            return ".".join(labels[:i]), f"{first}.{second}"
    return "", None


# ---------------------------------------------------------------- query building and DNS parsing

def encode_name(name):
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("utf-8")
        if not raw or len(raw) > 63:
            raise ValueError("bad DNS label")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def build_query(name, qtype):
    """One-question DNS query packet (id 0, recursion off, class IN)."""
    header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack(">HH", qtype, 1)


def _read_name(pkt, off):
    """Return (name, offset just past the name as it sits at off). Pointers must point strictly backwards."""
    labels = []
    pos = off
    end = None
    jumps = 0
    total = 0
    while True:
        if pos >= len(pkt):
            raise ValueError("truncated name")
        length = pkt[pos]
        if length & 0xC0 == 0xC0:
            if pos + 2 > len(pkt):
                raise ValueError("truncated pointer")
            target = ((length & 0x3F) << 8) | pkt[pos + 1]
            if end is None:
                end = pos + 2
            if target >= pos:
                raise ValueError("forward or self pointer")
            jumps += 1
            if jumps > MAX_JUMPS:
                raise ValueError("too many compression pointers")
            pos = target
            continue
        if length & 0xC0:
            raise ValueError("reserved label type")
        if length == 0:
            if end is None:
                end = pos + 1
            return ".".join(labels), end
        pos += 1
        if pos + length > len(pkt):
            raise ValueError("truncated label")
        total += length + 1
        if total > 255:
            raise ValueError("name too long")
        labels.append(pkt[pos:pos + length].decode("utf-8", "replace"))
        pos += length


def _read_record(pkt, off):
    name, off = _read_name(pkt, off)
    if off + 10 > len(pkt):
        raise ValueError("truncated record header")
    rtype, rclass, ttl, rdlen = struct.unpack_from(">HHIH", pkt, off)
    off += 10
    end = off + rdlen
    if end > len(pkt):
        raise ValueError("truncated rdata")
    rec = {"name": name, "type": QTYPE_NAME.get(rtype, f"TYPE{rtype}"),
           "class": rclass & 0x7FFF, "ttl": ttl}
    if rtype == QTYPE["A"]:
        if rdlen != 4:
            raise ValueError("bad A record length")
        rec["address"] = str(ipaddress.IPv4Address(bytes(pkt[off:end])))
    elif rtype == QTYPE["PTR"]:
        target, after = _read_name(pkt, off)
        if after > end:
            raise ValueError("PTR name runs past rdata")
        rec["target"] = target
    elif rtype == QTYPE["SRV"]:
        if rdlen < 7:
            raise ValueError("bad SRV record length")
        _prio, _weight, port = struct.unpack_from(">HHH", pkt, off)
        target, after = _read_name(pkt, off + 6)
        if after > end:
            raise ValueError("SRV target runs past rdata")
        rec["port"] = port
        rec["target"] = target
    elif rtype == QTYPE["TXT"]:
        rec["txt"] = bytes(pkt[off:end])
    return rec, end


def parse_dns(packet):
    """All records of a DNS packet (answer, authority and additional). Raises ValueError on malformed input."""
    if not isinstance(packet, (bytes, bytearray)):
        raise ValueError("packet is not bytes")
    if len(packet) < 12 or len(packet) > MAX_PACKET:
        raise ValueError("bad packet length")
    try:
        qdcount, ancount, nscount, arcount = struct.unpack_from(">4H", packet, 4)
        off = 12
        for _ in range(qdcount):
            _, off = _read_name(packet, off)
            if off + 4 > len(packet):
                raise ValueError("truncated question")
            off += 4
        records = []
        for _ in range(ancount + nscount + arcount):
            rec, off = _read_record(packet, off)
            records.append(rec)
        return records
    except (struct.error, IndexError, UnicodeError) as exc:
        raise ValueError(f"malformed DNS packet: {exc}") from None


def parse_txt(rdata):
    """Allowed TXT keys only (value clipped to 100 characters). Looks at most 32 entries."""
    out = {}
    if not isinstance(rdata, (bytes, bytearray)):
        return out
    pos = 0
    seen = 0
    while pos < len(rdata) and seen < MAX_TXT_KEYS:
        length = rdata[pos]
        pos += 1
        chunk = bytes(rdata[pos:pos + length])
        if len(chunk) < length:
            break
        pos += length
        seen += 1
        key, sep, value = chunk.decode("utf-8", "replace").partition("=")
        if key in TXT_KEYS and key not in out:
            out[key] = _clip(value) if sep else ""
    return out


# ---------------------------------------------------------------- SSDP and device description

def parse_ssdp(data):
    """Parse an SSDP NOTIFY, M-SEARCH or 200 response. Returns {} for anything else."""
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data[:MAX_PACKET]).decode("utf-8", "replace")
    else:
        text = str(data)[:MAX_PACKET]
    lines = text.replace("\r\n", "\n").split("\n")
    start = lines[0].strip().upper() if lines else ""
    if start.startswith("NOTIFY "):
        kind = "notify"
    elif start.startswith("HTTP/1.1 200"):
        kind = "response"
    elif start.startswith("M-SEARCH "):
        kind = "search"
    else:
        return {}
    headers = {}
    for line in lines[1:80]:
        name, sep, value = line.partition(":")
        if sep:
            headers.setdefault(name.strip().lower(), value.strip())
    return {
        "kind": kind,
        "server": _clip(headers.get("server", "")),
        "st": _clip(headers.get("st") or headers.get("nt", "")),
        "usn": _clip(headers.get("usn", ""), 256),
        "location": headers.get("location", "")[:512].strip(),
    }


def parse_description(xml_bytes):
    """Extract the device fields of a UPnP device description. Raises ValueError on DTDs, entities or bad XML."""
    if not isinstance(xml_bytes, (bytes, bytearray)):
        raise ValueError("description is not bytes")
    if len(xml_bytes) > DESC_MAX:
        raise ValueError("description too large")
    upper = bytes(xml_bytes).upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ValueError("DTD or entity declaration refused")
    try:
        root = ET.fromstring(bytes(xml_bytes))
    except ET.ParseError as exc:
        raise ValueError(f"bad XML: {exc}") from None
    device = next((el for el in root.iter() if _local_name(el.tag) == "device"), None)
    if device is None:
        return {}
    wanted = {"deviceType": "device_type", "friendlyName": "friendly_name", "manufacturer": "manufacturer",
              "modelName": "model_name", "modelNumber": "model_number"}
    out = {}
    for child in device:
        key = wanted.get(_local_name(child.tag))
        if key and key not in out:
            out[key] = _clip(child.text or "")
    return out


def allowed_location(url, src_ip):
    """True only for a private http:// LOCATION whose literal IPv4 host is the packet's private source."""
    try:
        if not _private_ipv4(src_ip):
            return False
        if not isinstance(url, str) or len(url) > 512:
            return False
        if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in url):
            return False
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "http":
            return False
        if parts.username is not None or parts.password is not None or "@" in parts.netloc:
            return False
        host = parts.hostname
        parts.port  # raises ValueError on a bad port
        if not host:
            return False
        return ipaddress.IPv4Address(host) == ipaddress.IPv4Address(src_ip)
    except ValueError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.URLError("redirect refused")


# No proxies from the environment: the description must come straight from the device.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def fetch_description(url):
    with _OPENER.open(url, timeout=DESC_TIMEOUT) as resp:
        body = resp.read(DESC_MAX + 1)
    if len(body) > DESC_MAX:
        raise ValueError("description too large")
    return parse_description(body)


# ---------------------------------------------------------------- host store

def _new_host(now):
    return {
        "mdns": {"hostname": "", "services": [], "names": [], "txt": {}},
        "ssdp": {"server": "", "types": [], "device_type": "", "friendly_name": "", "manufacturer": "",
                 "model": ""},
        "last_seen": _iso(now),
    }


def _fingerprint(host):
    """Content of a host without last_seen, to tell a real change from a repeated packet."""
    if host is None:
        return None
    return json.dumps([host["mdns"], host["ssdp"]], sort_keys=True)


def _add_service(m, svc):
    if svc is None or svc in m["services"] or len(m["services"]) >= MAX_SERVICES:
        return
    insort(m["services"], svc)


def _add_name(m, inst):
    inst = _clip(inst)
    if inst and inst not in m["names"] and len(m["names"]) < MAX_NAMES:
        m["names"].append(inst)


class Store:
    """Host records keyed by private IPv4 address. All methods are thread-safe."""

    def __init__(self, started=None):
        self._lock = threading.Lock()
        self.hosts = {}
        self._fetched = {}
        self.errors = deque(maxlen=ERRORS_KEEP)
        self.started = time.time() if started is None else started
        self.mdns_ok = False
        self.ssdp_ok = False
        self.dirty = False

    def _host(self, ip, now):
        host = self.hosts.get(ip)
        if host is None and len(self.hosts) < MAX_HOSTS:
            host = self.hosts[ip] = _new_host(now)
        return host

    def _apply_mdns(self, m, src, rec):
        rtype = rec.get("type")
        name = rec.get("name") or ""
        if rtype == "A":
            if rec.get("address") == src:
                m["hostname"] = _hostname(name)
            return
        if rtype == "PTR" and name.lower() == SERVICE_ENUM:
            _add_service(m, _split_service(rec.get("target") or "")[1])
            return
        inst, svc = _split_service(name)
        if svc is None:
            return
        if rtype == "PTR":
            _add_service(m, svc)
            t_inst, t_svc = _split_service(rec.get("target") or "")
            if t_svc == svc:
                _add_name(m, t_inst)
        elif rtype == "SRV":
            _add_service(m, svc)
            _add_name(m, inst)
            if not m["hostname"]:
                m["hostname"] = _hostname(rec.get("target") or "")
        elif rtype == "TXT":
            _add_service(m, svc)
            _add_name(m, inst)
            for key, value in parse_txt(rec.get("txt", b"")).items():
                if key in m["txt"] or len(m["txt"]) < MAX_TXT_KEYS:
                    m["txt"][key] = value

    def update_mdns(self, src, records, now=None):
        """Merge the parsed records of one mDNS packet from src. True when src became a new host."""
        if not _private_ipv4(src):
            return False
        relevant = [r for r in records if isinstance(r, dict) and r.get("type") in ("A", "PTR", "SRV", "TXT")]
        if not relevant:
            return False
        now = time.time() if now is None else now
        with self._lock:
            host = self.hosts.get(src)
            before = _fingerprint(host)
            created = host is None
            host = self._host(src, now)
            if host is None:
                return False
            for rec in relevant:
                self._apply_mdns(host["mdns"], src, rec)
            host["last_seen"] = _iso(now)
            if _fingerprint(host) != before:
                self.dirty = True
            return created

    def update_ssdp(self, src, headers, now=None):
        """Merge one parsed SSDP message from src. M-SEARCH requests from others are ignored."""
        if not _private_ipv4(src) or not isinstance(headers, dict):
            return False
        if headers.get("kind") not in ("notify", "response"):
            return False
        server = _clip(headers.get("server", ""))
        st = _clip(headers.get("st", ""))
        if not (server or st):
            return False
        now = time.time() if now is None else now
        with self._lock:
            host = self.hosts.get(src)
            before = _fingerprint(host)
            created = host is None
            host = self._host(src, now)
            if host is None:
                return False
            ssdp = host["ssdp"]
            if server:
                ssdp["server"] = server
            if st and st not in ssdp["types"] and len(ssdp["types"]) < MAX_TYPES:
                ssdp["types"].append(st)
            host["last_seen"] = _iso(now)
            if _fingerprint(host) != before:
                self.dirty = True
            return created

    def update_description(self, ip, info):
        """Fill device fields from a fetched description. Only hosts already seen over SSDP."""
        if not _private_ipv4(ip) or not info:
            return
        with self._lock:
            host = self.hosts.get(ip)
            if host is None:
                return
            before = _fingerprint(host)
            ssdp = host["ssdp"]
            ssdp["device_type"] = _clip(info.get("device_type", "")) or ssdp["device_type"]
            ssdp["friendly_name"] = _clip(info.get("friendly_name", "")) or ssdp["friendly_name"]
            ssdp["manufacturer"] = _clip(info.get("manufacturer", "")) or ssdp["manufacturer"]
            model = " ".join(x for x in (_clip(info.get("model_name", "")),
                                         _clip(info.get("model_number", ""))) if x)
            ssdp["model"] = _clip(model) or ssdp["model"]
            if _fingerprint(host) != before:
                self.dirty = True

    def claim_fetch(self, url, now=None):
        """True once per URL per DESC_TTL. Marks the URL as fetched."""
        now = time.time() if now is None else now
        with self._lock:
            last = self._fetched.get(url)
            if last is not None and now - last < DESC_TTL:
                return False
            if len(self._fetched) >= MAX_FETCH_URLS:
                self._drop_old_fetches(now)
                if len(self._fetched) >= MAX_FETCH_URLS:
                    return False
            self._fetched[url] = now
            return True

    def _drop_old_fetches(self, now):
        for url, when in list(self._fetched.items()):
            if now - when >= DESC_TTL:
                del self._fetched[url]

    def prune(self, now=None):
        """Drop hosts not seen for PRUNE_AGE and expired fetch records. Returns the number of hosts removed."""
        now = time.time() if now is None else now
        with self._lock:
            gone = []
            for ip, host in self.hosts.items():
                try:
                    seen = _from_iso(host["last_seen"])
                except (KeyError, TypeError, ValueError):
                    seen = 0.0
                if now - seen > PRUNE_AGE:
                    gone.append(ip)
            for ip in gone:
                del self.hosts[ip]
            self._drop_old_fetches(now)
            if gone:
                self.dirty = True
            return len(gone)

    def record_error(self, message):
        with self._lock:
            self.errors.append(_clip(message, 200))

    def mark_dirty(self):
        with self._lock:
            self.dirty = True

    def consume_dirty(self):
        with self._lock:
            changed, self.dirty = self.dirty, False
            return changed

    def service_types(self):
        with self._lock:
            found = set()
            for host in self.hosts.values():
                found.update(host["mdns"]["services"])
            return sorted(found)

    def load(self, data):
        """Restore hosts from a previous output file. Bad entries are skipped. Returns the count loaded."""
        hosts = data.get("hosts") if isinstance(data, dict) else None
        if not isinstance(hosts, dict):
            return 0
        loaded = 0
        with self._lock:
            for ip, rec in hosts.items():
                if len(self.hosts) >= MAX_HOSTS:
                    break
                if not _private_ipv4(ip) or not isinstance(rec, dict):
                    continue
                try:
                    seen = _from_iso(rec["last_seen"])
                except (KeyError, TypeError, ValueError):
                    continue
                m_in = rec.get("mdns") if isinstance(rec.get("mdns"), dict) else {}
                s_in = rec.get("ssdp") if isinstance(rec.get("ssdp"), dict) else {}
                host = _new_host(seen)
                m = host["mdns"]
                m["hostname"] = _text(m_in.get("hostname"))
                m["services"] = sorted(set(_strings(m_in.get("services"), MAX_SERVICES)))[:MAX_SERVICES]
                m["names"] = _strings(m_in.get("names"), MAX_NAMES)
                txt = m_in.get("txt") if isinstance(m_in.get("txt"), dict) else {}
                m["txt"] = {k: _text(v) for k, v in txt.items() if k in TXT_KEYS}
                s = host["ssdp"]
                for key in ("server", "device_type", "friendly_name", "manufacturer", "model"):
                    s[key] = _text(s_in.get(key))
                s["types"] = _strings(s_in.get("types"), MAX_TYPES)
                self.hosts[ip] = host
                loaded += 1
        return loaded

    def snapshot(self, now=None):
        now = time.time() if now is None else now
        with self._lock:
            hosts = copy.deepcopy(self.hosts)
            errors = list(self.errors)
        return {
            "time": _iso(now),
            "agent": {"started": _iso(self.started), "mdns": self.mdns_ok, "ssdp": self.ssdp_ok,
                      "errors": errors},
            "hosts": hosts,
        }


# ---------------------------------------------------------------- agent (sockets and threads)

def _env_int(env, key, default, low, high):
    raw = (env.get(key) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return min(max(value, low), high)


class Agent:
    def __init__(self, env):
        self.store = Store()
        self.interval = _env_int(env, "DISCOVERY_INTERVAL", 300, 10, 86400)
        self.out_path = (env.get("DISCOVERY_OUT") or "").strip() or "/out/passive.json"
        self.iface = (env.get("DISCOVERY_IFACE_IP") or "").strip()
        if self.iface:
            try:
                ipaddress.IPv4Address(self.iface)
            except ValueError:
                self.store.record_error("DISCOVERY_IFACE_IP is not an IPv4 address, using any interface")
                self.iface = ""
        self.stop = threading.Event()
        self.socks = {}
        self.jobs = queue.Queue(maxsize=64)
        self.threads = []

    def request_stop(self, signum, frame):
        self.stop.set()

    def _udp_socket(self, port, group):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sock.bind(("0.0.0.0", port))
            mreq = struct.pack("4s4s", socket.inet_aton(group),
                               socket.inet_aton(self.iface or "0.0.0.0"))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            self._set_multicast_options(sock)
            sock.setblocking(False)
        except OSError:
            sock.close()
            raise
        return sock

    def _set_multicast_options(self, sock):
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        if self.iface:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.iface))

    def setup(self):
        """Bind each protocol on its own. A failed bind disables only that protocol."""
        try:
            self.socks["mdns"] = self._udp_socket(MDNS_PORT, MDNS_GROUP)
            self.store.mdns_ok = True
        except OSError as exc:
            self.store.record_error(f"mdns disabled: {exc}")
        try:
            self.socks["ssdp"] = self._udp_socket(SSDP_PORT, SSDP_GROUP)
            self.store.ssdp_ok = True
        except OSError as exc:
            self.store.record_error(f"ssdp disabled: {exc}")

    # -- inbound

    def _listen(self, name, sock, handler):
        while not self.stop.is_set():
            try:
                ready, _, _ = select.select([sock], [], [], 1.0)
            except (OSError, ValueError):
                self.store.record_error(f"{name}: listener stopped")
                return
            if not ready:
                continue
            try:
                data, addr = sock.recvfrom(MAX_PACKET + 1)
            except BlockingIOError:
                continue
            except OSError as exc:
                self.store.record_error(f"{name}: recv failed: {exc.strerror}")
                self.stop.wait(0.5)
                continue
            if len(data) > MAX_PACKET:
                continue
            try:
                handler(data, addr[0])
            except Exception:  # one bad packet must never stop the listener
                log.debug("%s: packet handler failed", name, exc_info=True)

    def _on_mdns(self, data, src):
        if not _private_ipv4(src):
            return
        try:
            records = parse_dns(data)
        except ValueError:
            return
        if self.store.update_mdns(src, records):
            log.info("new host %s (mdns)", src)

    def _on_ssdp(self, data, src):
        if not _private_ipv4(src):
            return
        headers = parse_ssdp(data)
        if not headers or headers.get("kind") == "search":
            return
        if self.store.update_ssdp(src, headers):
            log.info("new host %s (ssdp)", src)
        location = headers.get("location", "")
        if location and allowed_location(location, src) and self.store.claim_fetch(location):
            try:
                self.jobs.put_nowait((location, src))
            except queue.Full:
                log.debug("description queue full, skipping %s", location)

    def _worker(self):
        while not self.stop.is_set():
            try:
                location, ip = self.jobs.get(timeout=1.0)
            except queue.Empty:
                continue
            try:
                info = fetch_description(location)
            except Exception as exc:  # any failure just means no device details for this host
                log.debug("description %s failed: %s", location, exc)
                continue
            self.store.update_description(ip, info)

    # -- outbound

    def _mdns_cycle(self):
        sock = self.socks.get("mdns")
        if sock is None:
            return
        names = [SERVICE_ENUM] + self.store.service_types()[:MAX_QUERY_TYPES - 1]
        for name in names:
            try:
                sock.sendto(build_query(name, QTYPE["PTR"]), (MDNS_GROUP, MDNS_PORT))
            except (OSError, ValueError) as exc:
                self.store.record_error(f"mdns query failed: {exc}")
                return

    def _ssdp_send(self):
        sock = self.socks.get("ssdp")
        if sock is None:
            return
        try:
            sock.sendto(MSEARCH, (SSDP_GROUP, SSDP_PORT))
        except OSError as exc:
            self.store.record_error(f"ssdp search failed: {exc}")

    def _search_loop(self):
        """Ephemeral-socket M-SEARCH: unicast replies are read for SEARCH_WINDOW seconds per interval."""
        while not self.stop.is_set():
            self._search_once()
            self.stop.wait(self.interval)

    def _search_once(self):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._set_multicast_options(sock)
            sock.sendto(MSEARCH, (SSDP_GROUP, SSDP_PORT))
            deadline = time.monotonic() + SEARCH_WINDOW
            while not self.stop.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                ready, _, _ = select.select([sock], [], [], remaining)
                if not ready:
                    break
                data, addr = sock.recvfrom(MAX_PACKET + 1)
                if len(data) <= MAX_PACKET:
                    self._on_ssdp(data, addr[0])
        except OSError as exc:
            self.store.record_error(f"ssdp search socket: {exc.strerror or exc}")
        finally:
            if sock is not None:
                sock.close()

    # -- output

    def _load_existing(self):
        try:
            with open(self.out_path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            self.store.record_error(f"could not load previous output: {exc}")
            return
        count = self.store.load(data)
        log.info("loaded %d hosts from %s", count, self.out_path)

    def _write(self):
        snap = self.store.snapshot(time.time())
        tmp = self.out_path + ".tmp"
        try:
            os.makedirs(os.path.dirname(self.out_path) or ".", exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(snap, fh, separators=(",", ":"))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.out_path)
            return True
        except OSError as exc:
            self.store.record_error(f"write failed: {exc.strerror or exc}")
            self.store.mark_dirty()
            return False

    # -- main

    def run(self):
        self.setup()
        self._load_existing()
        listeners = [("mdns", self.socks.get("mdns"), self._on_mdns),
                     ("ssdp", self.socks.get("ssdp"), self._on_ssdp)]
        for name, sock, handler in listeners:
            if sock is not None:
                self.threads.append(threading.Thread(target=self._listen, args=(name, sock, handler),
                                                     name=f"{name}-listen", daemon=True))
        self.threads.append(threading.Thread(target=self._worker, name="describe", daemon=True))
        if self.store.ssdp_ok:
            self.threads.append(threading.Thread(target=self._search_loop, name="ssdp-search", daemon=True))
        for thread in self.threads:
            thread.start()

        next_query = time.monotonic()
        next_write = time.monotonic() + WRITE_EVERY
        while not self.stop.is_set():
            now = time.monotonic()
            if now >= next_query:
                self._mdns_cycle()
                self._ssdp_send()
                next_query = now + self.interval
            if now >= next_write:
                self.store.prune(time.time())
                if self.store.consume_dirty():
                    self._write()
                next_write = now + WRITE_EVERY
            self.stop.wait(1.0)

        # SIGTERM or SIGINT: always write the current state before exiting.
        self.store.prune(time.time())
        self._write()
        for thread in self.threads:
            thread.join(timeout=2)
        for sock in self.socks.values():
            sock.close()
        log.info("stopped")


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    agent = Agent(os.environ)
    signal.signal(signal.SIGTERM, agent.request_stop)
    signal.signal(signal.SIGINT, agent.request_stop)
    agent.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
