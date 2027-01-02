"""Pure-logic tests for the discovery agent (no network, no sockets). Run from backend/:
  python3 tests/test_sniffer.py   (stdlib only)"""
import json
import os
import socket
import struct
import sys
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import sniffer as sn  # noqa: E402

ok = 0


def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1


def raises_value_error(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return True
    return False


# ---- packet builder with name compression (tests only)

PTR, SRV, TXT, A = 12, 33, 16, 1


class Builder:
    def __init__(self):
        self.buf = bytearray(12)  # header, filled in by finish()
        self.offsets = {}

    def name(self, name):
        labels = name.split(".")
        for i in range(len(labels)):
            suffix = ".".join(labels[i:])
            if suffix in self.offsets:
                self.buf += struct.pack(">H", 0xC000 | self.offsets[suffix])
                return
            self.offsets[suffix] = len(self.buf)
            raw = labels[i].encode()
            self.buf.append(len(raw))
            self.buf += raw
        self.buf.append(0)

    def record(self, name, rtype, write_rdata):
        self.name(name)
        self.buf += struct.pack(">HHIH", rtype, 0x8001, 120, 0)  # cache-flush bit set on class IN
        start = len(self.buf)
        write_rdata(self)
        struct.pack_into(">H", self.buf, start - 2, len(self.buf) - start)

    def finish(self, qd=0, an=0, ns=0, ar=0):
        struct.pack_into(">H", self.buf, 2, 0x8400)
        struct.pack_into(">4H", self.buf, 4, qd, an, ns, ar)
        return bytes(self.buf)


def txt_rdata(entries):
    return b"".join(bytes([len(e)]) + e for e in entries)


def airplay_packet():
    b = Builder()
    b.record("_airplay._tcp.local", PTR, lambda w: w.name("Living Room._airplay._tcp.local"))
    b.record("Living Room._airplay._tcp.local", SRV,
             lambda w: (w.buf.extend(struct.pack(">HHH", 0, 0, 7000)), w.name("living-room.local")))
    b.record("Living Room._airplay._tcp.local", TXT,
             lambda w: w.buf.extend(txt_rdata([b"md=0,1,2", b"model=AppleTV3,2", b"am=AppleTV3,2",
                                               b"rpMd=iPhone", b"secret=abc123"])))
    b.record("living-room.local", A, lambda w: w.buf.extend(socket.inet_aton("192.168.1.50")))
    return b.finish(an=1, ar=3)


AIRPLAY = airplay_packet()
MDNS_SRC = "192.168.1.50"

# ---- build_query

q = sn.build_query("_services._dns-sd._udp.local", 12)
check("query header: id 0, one question", q[:12] == struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0))
check("query name and type/class",
      q[12:] == b"\x09_services\x07_dns-sd\x04_udp\x05local\x00" + struct.pack(">HH", 12, 1))

# ---- parse_dns on a real compressed packet

records = sn.parse_dns(AIRPLAY)
types = [r["type"] for r in records]
check("airplay packet parses to PTR, SRV, TXT, A", types == ["PTR", "SRV", "TXT", "A"])
check("PTR target decompressed",
      records[0]["name"] == "_airplay._tcp.local" and records[0]["target"] == "Living Room._airplay._tcp.local")
check("SRV port and target", records[1]["port"] == 7000 and records[1]["target"] == "living-room.local")
check("A record address", records[3]["address"] == "192.168.1.50" and records[3]["name"] == "living-room.local")
check("compression pointers really used", struct.pack(">H", 0xC000 | 12) in AIRPLAY)

# ---- malformed input raises ValueError, never hangs

pointer_self = bytearray(12) + bytearray(b"\xC0\x0C")
pointer_self[5] = 1  # one question at offset 12 whose name points at itself
check("self pointer loop raises ValueError", raises_value_error(sn.parse_dns, bytes(pointer_self)))

loop = bytearray(12) + bytearray(b"\xC0\x0E\xC0\x0C")
loop[5] = 1
check("two-pointer loop raises ValueError", raises_value_error(sn.parse_dns, bytes(loop)))

def chain_packet(hops):
    """Record 1 holds a chain of `hops` backward pointers in unknown-type rdata (skipped by the parser);
    record 2's name is a pointer to the end of that chain."""
    buf = bytearray(12)
    buf[7] = 2  # ancount
    buf += b"\x01a\x00"
    buf += struct.pack(">HHIH", 99, 1, 0, 0)
    rdlen_at = len(buf) - 2
    start = len(buf)
    prev = 12
    for _ in range(hops):
        pos = len(buf)
        buf += struct.pack(">H", 0xC000 | prev)
        prev = pos
    struct.pack_into(">H", buf, rdlen_at, len(buf) - start)
    buf += struct.pack(">H", 0xC000 | prev) + struct.pack(">HHIH", 99, 1, 0, 0)
    return bytes(buf)


check("pointer chain within the limit resolves", sn.parse_dns(chain_packet(5))[1]["name"] == "a")
check("pointer chain deeper than the limit raises ValueError",
      raises_value_error(sn.parse_dns, chain_packet(20)))

check("every truncated prefix raises ValueError",
      all(raises_value_error(sn.parse_dns, AIRPLAY[:n]) for n in range(len(AIRPLAY))))
check("non-bytes input raises ValueError", raises_value_error(sn.parse_dns, "not bytes"))
check("oversized packet raises ValueError", raises_value_error(sn.parse_dns, b"\x00" * (sn.MAX_PACKET + 1)))

# ---- TXT

txt = sn.parse_txt(txt_rdata([b"md=0,1,2", b"model=AppleTV3,2", b"secret=abc", b"rpMd=iPhone", b"fn=Den"]))
check("txt keeps allowed keys only", txt == {"md": "0,1,2", "model": "AppleTV3,2", "rpMd": "iPhone", "fn": "Den"})
check("txt flag key without value", sn.parse_txt(txt_rdata([b"ty"])) == {"ty": ""})
check("txt value clipped to 100 chars", len(sn.parse_txt(txt_rdata([b"md=" + b"x" * 150])).get("md", "")) == 100)
many = [b"junk%d=1" % i for i in range(40)] + [b"md=late"]
check("txt looks at no more than 32 entries", "md" not in sn.parse_txt(txt_rdata(many)))
check("txt truncated length is tolerated", sn.parse_txt(b"\x09model=x") == {})

# ---- SSDP

NOTIFY = (b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\n"
          b"NTS: ssdp:alive\r\nUSN: uuid:1234::upnp:rootdevice\r\nSERVER: Linux/5.4 UPnP/1.0 Test/1.0\r\n"
          b"LOCATION: http://192.168.1.60:49152/desc.xml\r\n\r\n")
n = sn.parse_ssdp(NOTIFY)
check("ssdp notify kind", n["kind"] == "notify")
check("ssdp notify NT, SERVER, LOCATION, USN",
      n["st"] == "upnp:rootdevice" and n["server"] == "Linux/5.4 UPnP/1.0 Test/1.0"
      and n["location"] == "http://192.168.1.60:49152/desc.xml" and n["usn"].startswith("uuid:1234"))
reply = sn.parse_ssdp(b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
                      b"SERVER: Acme/2\r\nLOCATION: http://192.168.1.61/d.xml\r\n\r\n")
check("ssdp 200 reply uses ST", reply["kind"] == "response" and reply["st"].endswith("MediaRenderer:1"))
check("ssdp garbage is empty", sn.parse_ssdp(b"hello there") == {})
check("ssdp M-SEARCH kind", sn.parse_ssdp(sn.MSEARCH)["kind"] == "search")

# ---- description XML

DESC = (b'<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
        b"<deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>"
        b"<friendlyName>Den TV</friendlyName><manufacturer>Acme</manufacturer>"
        b"<modelName>Box</modelName><modelNumber>X1</modelNumber></device></root>")
d = sn.parse_description(DESC)
check("description fields, namespace ignored",
      d == {"device_type": "urn:schemas-upnp-org:device:MediaRenderer:1", "friendly_name": "Den TV",
            "manufacturer": "Acme", "model_name": "Box", "model_number": "X1"})
check("description with DOCTYPE refused", raises_value_error(
    sn.parse_description, b'<?xml version="1.0"?><!DOCTYPE root [<!ENTITY x "y">]><root/>'))
check("description with ENTITY refused", raises_value_error(
    sn.parse_description, b'<root><device><friendlyName>&x;</friendlyName></device><!ENTITY a "b"></root>'))
check("description malformed xml raises ValueError", raises_value_error(sn.parse_description, b"<root><device>"))
check("description too large refused", raises_value_error(sn.parse_description, b"<a>" + b"x" * sn.DESC_MAX))

# ---- allowed_location

SRC = "192.168.1.60"
check("location allowed: http, same private host",
      sn.allowed_location("http://192.168.1.60:49152/desc.xml", SRC))
check("location wrong host refused", not sn.allowed_location("http://192.168.1.61/desc.xml", SRC))
check("location public IP refused", not sn.allowed_location("http://8.8.8.8/desc.xml", "8.8.8.8"))
check("location https refused", not sn.allowed_location("https://192.168.1.60/desc.xml", SRC))
check("location userinfo trick refused",
      not sn.allowed_location("http://192.168.1.5@evil/", "192.168.1.5"))
check("location userinfo with private host refused",
      not sn.allowed_location("http://user@192.168.1.60/desc.xml", SRC))
check("location hostname (not literal IP) refused",
      not sn.allowed_location("http://evil.example/desc.xml", SRC))
check("location with public source refused", not sn.allowed_location("http://1.1.1.1/x", "1.1.1.1"))
check("location from loopback refused", not sn.allowed_location("http://127.0.0.1/x", "127.0.0.1"))
check("location bad port refused", not sn.allowed_location("http://192.168.1.60:99999/x", SRC))
check("location with spaces refused", not sn.allowed_location("http://192.168.1.60/a b", SRC))
try:
    sn._NoRedirect().redirect_request(None, None, 302, "Found", {}, "http://192.168.1.99/")
    redirect_refused = False
except urllib.error.URLError:
    redirect_refused = True
check("no-redirect handler refuses redirects", redirect_refused)

# ---- Store: mDNS

store = sn.Store()
NOW = 1_800_000_000.0
check("private mdns packet creates host", store.update_mdns(MDNS_SRC, records, now=NOW) is True)
check("mdns packet from public source ignored", not store.update_mdns("8.8.8.8", records, now=NOW))
check("loopback source ignored", not store.update_mdns("127.0.0.1", records, now=NOW))
check("second packet is not a new host", store.update_mdns(MDNS_SRC, records, now=NOW + 1) is False)
snap = store.snapshot(NOW)
host = snap["hosts"][MDNS_SRC]
check("mdns hostname from A record, .local stripped", host["mdns"]["hostname"] == "living-room")
check("mdns services sorted", host["mdns"]["services"] == ["_airplay._tcp"])
check("mdns instance names", host["mdns"]["names"] == ["Living Room"])
check("mdns txt keeps allowed keys only",
      host["mdns"]["txt"] == {"md": "0,1,2", "model": "AppleTV3,2", "am": "AppleTV3,2", "rpMd": "iPhone"})
check("last_seen recorded", host["last_seen"] == sn._iso(NOW + 1))

hn = sn.Store()
hn.update_mdns("192.168.1.70", [
    {"name": "Front._ipp._tcp.local", "type": "SRV", "target": "printer-2.local", "port": 631},
    {"name": "_ipp._tcp.local", "type": "PTR", "target": "Front._ipp._tcp.local"},
], now=NOW)
check("SRV target used as hostname when no A record",
      hn.snapshot(NOW)["hosts"]["192.168.1.70"]["mdns"]["hostname"] == "printer-2")

meta = sn.Store()
meta.update_mdns("192.168.1.71", [{"name": sn.SERVICE_ENUM, "type": "PTR", "target": "_ipp._tcp.local"}], now=NOW)
check("service enumeration answer adds the service type",
      meta.snapshot(NOW)["hosts"]["192.168.1.71"]["mdns"]["services"] == ["_ipp._tcp"])

# caps
capped = sn.Store()
svc_records = [{"name": f"_svc{i}._tcp.local", "type": "PTR", "target": f"x._svc{i}._tcp.local"}
               for i in range(100)]
capped.update_mdns("10.0.0.9", svc_records, now=NOW)
check("services capped at 64", len(capped.snapshot(NOW)["hosts"]["10.0.0.9"]["mdns"]["services"]) == 64)
name_records = [{"name": "_x._tcp.local", "type": "PTR", "target": f"Name {i}._x._tcp.local"} for i in range(30)]
capped.update_mdns("10.0.0.10", name_records, now=NOW)
check("instance names capped at 16", len(capped.snapshot(NOW)["hosts"]["10.0.0.10"]["mdns"]["names"]) == 16)

hosts_store = sn.Store()
for i in range(2050):
    hosts_store.update_mdns(str(socket.inet_ntoa(struct.pack(">I", 0x0A000001 + i))),
                            [{"name": "_x._tcp.local", "type": "PTR", "target": "a._x._tcp.local"}], now=NOW)
check("hosts capped at 2048", len(hosts_store.hosts) == sn.MAX_HOSTS)

# ---- Store: SSDP and description

ss = sn.Store()
check("ssdp notify creates host",
      ss.update_ssdp(SRC, sn.parse_ssdp(NOTIFY), now=NOW) is True)
ss.update_ssdp(SRC, reply, now=NOW)
ss.update_ssdp(SRC, sn.parse_ssdp(sn.MSEARCH), now=NOW)  # M-SEARCH from others: ignored
ss.update_description(SRC, d)
sh = ss.snapshot(NOW)["hosts"][SRC]["ssdp"]
check("ssdp server (latest wins) and types", sh["server"] == "Acme/2" and len(sh["types"]) == 2)
check("description fills device fields",
      sh["device_type"].endswith("MediaRenderer:1") and sh["friendly_name"] == "Den TV"
      and sh["manufacturer"] == "Acme" and sh["model"] == "Box X1")
check("description for unknown host ignored", ss.update_description("10.9.9.9", d) is None)
check("ssdp from public source ignored",
      not ss.update_ssdp("8.8.4.4", sn.parse_ssdp(NOTIFY), now=NOW))

check("location fetched once per 24 h",
      ss.claim_fetch("http://192.168.1.60/d.xml", now=NOW) is True
      and ss.claim_fetch("http://192.168.1.60/d.xml", now=NOW + 60) is False)
check("location fetchable again after 24 h",
      ss.claim_fetch("http://192.168.1.60/d.xml", now=NOW + sn.DESC_TTL + 1) is True)

# ---- Store: prune, load, snapshot

pr = sn.Store()
pr.update_mdns("10.0.0.5", records, now=NOW)
pr.update_mdns("10.0.0.6", records, now=NOW - 8 * 86400)
check("prune removes hosts unseen for 7 days", pr.prune(NOW) == 1 and "10.0.0.6" not in pr.hosts)
check("prune keeps recent hosts", "10.0.0.5" in pr.hosts)
check("prune with a clean store removes nothing", sn.Store().prune(NOW) == 0)

snap = pr.snapshot(NOW)
check("snapshot top-level shape", set(snap) == {"time", "agent", "hosts"})
check("snapshot agent shape",
      set(snap["agent"]) == {"started", "mdns", "ssdp", "errors"} and snap["agent"]["errors"] == [])
check("snapshot host shape", set(snap["hosts"]["10.0.0.5"]) == {"mdns", "ssdp", "last_seen"})
round_trip = json.loads(json.dumps(snap))
check("snapshot is plain JSON", round_trip["hosts"]["10.0.0.5"]["mdns"]["hostname"] == "living-room")

restart = sn.Store()
check("history loads on restart", restart.load(round_trip) == 1 and "10.0.0.5" in restart.hosts)
check("bad file content loads nothing", sn.Store().load({"hosts": ["nope"]}) == 0)

errs = sn.Store()
for i in range(12):
    errs.record_error(f"error {i}")
check("errors keep the last 10", len(errs.snapshot(NOW)["agent"]["errors"]) == 10
      and errs.snapshot(NOW)["agent"]["errors"][-1] == "error 11")

print(f"sniffer: {ok} checks passed")
