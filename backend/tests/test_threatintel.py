"""Pure-logic tests for threat intel on flows (no network, no Docker). Run:
  docker compose exec -T backend python - < backend/tests/test_threatintel.py
or from backend/: python3 tests/test_threatintel.py (stdlib only)."""
import json
import os
import sys
import tempfile
import threading
import time

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import threatintel as ti  # noqa: E402

ok = 0


def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1


# ---- feed parsing
check("lines feed skips comments and blanks",
      ti.parse_feed("lines", "# head\n1.2.3.4\n\n 5.6.7.8 \n#x\n") == ["1.2.3.4", "5.6.7.8"])
check("spamhaus jsonl keeps cidrs only",
      ti.parse_feed("jsonl-cidr", '{"cidr":"1.10.16.0/20","sblid":"x"}\nnot json\n{"type":"metadata"}\n')
      == ["1.10.16.0/20"])

# ---- Nets
n = ti.Nets(["10.0.0.0/8", "203.0.113.7", "bad", "2001:db8::/32"])
check("nets: cidr member", "10.9.8.7" in n)
check("nets: host member", "203.0.113.7" in n and "203.0.113.8" not in n)
check("nets: ignores garbage and v6", len(n) == 2 and "::1" not in n)

# ---- feeds from disk
fd = tempfile.mkdtemp()
open(os.path.join(fd, "feodo.txt"), "w").write("# url\n198.51.100.66\n")
open(os.path.join(fd, "spamhaus-drop.txt"), "w").write("# url\n203.0.113.0/24\n")
feeds = ti.load_feeds(fd)
check("feeds loaded", len(feeds["feodo.txt"][0]) == 1 and feeds["feodo.txt"][1] is not None)
check("missing feed is empty", ti.load_feeds(tempfile.mkdtemp())["feodo.txt"][1] is None)

T0 = 1_700_000_000


def flow(src, dst, port, proto=6, t=0.0, sampler="192.168.88.1"):
    return {"src_addr": src, "dst_addr": dst, "dst_port": port, "proto": proto,
            "time_received_ns": int((T0 + t) * 1e9), "sampler_address": sampler}


def analyzer(**kw):
    return ti.Analyzer(feeds, clients=["192.168.88.0/24"], ignore=kw.get("ignore", ["192.168.88.10"]),
                       exporters=kw.get("exporters", ["192.168.88.1"]))


a = analyzer()
ev = a.handle(flow("192.168.88.50", "198.51.100.66", 443))
check("c2 hit is critical", [(e["kind"], e["severity"]) for e in ev] == [("c2", "critical")])
ev = a.handle(flow("192.168.88.50", "203.0.113.9", 80, proto="TCP"))
check("drop hit (proto as name)", [e["kind"] for e in ev] == ["bad-network"])
check("smtp-out", [e["kind"] for e in a.handle(flow("192.168.88.51", "8.8.4.4", 25))] == ["smtp-out"])
check("smtp over udp ignored", a.handle(flow("192.168.88.51", "8.8.4.4", 25, proto=17)) == [])
check("miner", [e["kind"] for e in a.handle(flow("192.168.88.52", "8.8.4.4", 3333))] == ["miner"])
check("game port 7777 is not a miner", a.handle(flow("192.168.88.52", "8.8.4.4", 7777)) == [])
check("normal https is quiet", a.handle(flow("192.168.88.53", "1.1.1.1", 443)) == [])

# only LAN -> internet counts
check("return direction ignored", a.handle(flow("198.51.100.66", "192.168.88.50", 50000)) == [])
check("lan to lan ignored", a.handle(flow("192.168.88.50", "192.168.88.60", 445)) == [])
check("ignored client", a.handle(flow("192.168.88.10", "198.51.100.66", 443)) == [])
check("other subnet ignored", a.handle(flow("10.1.1.1", "198.51.100.66", 443)) == [])

# exporter allow-list: spoofed flows from another LAN host are dropped and counted
before = a.ignored_exporter
check("foreign exporter dropped", a.handle(flow("192.168.88.50", "198.51.100.66", 443, sampler="192.168.88.99")) == [])
check("foreign exporter counted", a.ignored_exporter == before + 1)
check("no allow-list accepts any exporter",
      len(analyzer(exporters=[]).handle(flow("192.168.88.50", "198.51.100.66", 443, sampler="x"))) == 1)

# worm scan: 20 distinct internet hosts on worm ports within 60 s
w = analyzer()
hits = []
for i in range(25):
    hits += w.handle(flow("192.168.88.70", "8.8.%d.%d" % (i // 250, i % 250 + 1), 445, t=i))
check("worm-scan fires at threshold", any(e["kind"] == "worm-scan" for e in hits))
check("worm-scan not before threshold",
      not any(e["kind"] == "worm-scan" for e in analyzer().handle(flow("192.168.88.70", "8.8.8.8", 445))))
slow = analyzer()
slow_hits = []
for i in range(25):  # one host every 5 s: never 20 inside a 60 s window
    slow_hits += slow.handle(flow("192.168.88.71", "9.9.9.%d" % (i + 1), 22, t=i * 5))
check("slow scan below window", not any(e["kind"] == "worm-scan" for e in slow_hits))

# window capped (a masscan can't grow memory)
cap = analyzer()
for i in range(5000):
    cap.handle(flow("192.168.88.72", "11.%d.%d.%d" % (i >> 16 & 255, i >> 8 & 255, i & 255), 80, t=i * 0.001))
check("fanout window capped", len(cap.window["192.168.88.72"]["fanout"]) <= 2 * ti.RULES["fanout_hosts_per_min"])
cap.prune(T0 + 10_000)
check("prune drops quiet clients", "192.168.88.72" not in cap.window)

# ---- aggregation + findings
agg = ti.Aggregator()
agg.add(a.handle(flow("192.168.88.80", "198.51.100.66", 443, t=1)))
agg.add(a.handle(flow("192.168.88.80", "198.51.100.66", 8080, t=2)))
agg.add(a.handle(flow("192.168.88.80", "8.8.4.4", 25, t=3)))
entries = agg.take()
check("one entry per client and kind", sorted(e["kind"] for e in entries) == ["c2", "smtp-out"])
c2 = next(e for e in entries if e["kind"] == "c2")
check("repeats counted", c2["count"] == 2 and c2["last"] == T0 + 2)
check("take empties", agg.take() == [])


class Dev:
    id, name = "nas", "Living-room NAS"


found = ti.to_findings(entries, {"192.168.88.80": Dev()})
f = next(x for x in found if x["cve"] == "THREAT-C2")
check("finding shape", f["host"] == "192.168.88.80" and f["severity"] == "critical" and f["sources"] == ["flows"])
check("finding device", f["device"] == "nas" and f["device_name"] == "Living-room NAS")
check("finding threat detail", f["threat"]["hits"] == 2 and f["threat"]["targets"] == ["198.51.100.66"])
check("unknown device falls back to ip",
      ti.to_findings([{**c2, "client": "192.168.88.81"}])[0]["device_name"] == "192.168.88.81")

# ---- follower: partial lines, resume, truncation
path = os.path.join(tempfile.mkdtemp(), "flows.jsonl")
open(path, "w").write(json.dumps({"old": 1}) + "\n")
stop = threading.Event()
fol = ti.Follower(path, None, stop)
got = []


def run():
    for line in fol:
        got.append(json.loads(line))


t = threading.Thread(target=run, daemon=True)
t.start()
time.sleep(0.3)
with open(path, "a") as fh:
    fh.write('{"a": 1}\n{"b":')
    fh.flush()
    time.sleep(0.8)
    check("old content skipped, partial line held back", got == [{"a": 1}])
    fh.write(' 2}\n')
time.sleep(0.8)
check("partial line completed", got == [{"a": 1}, {"b": 2}])
ino, pos = fol.ino, fol.pos
open(path, "w").close()  # flow-rotate truncates
time.sleep(0.8)
with open(path, "a") as fh:
    fh.write('{"c": 3}\n')
time.sleep(1.2)
check("reads after truncation", got[-1] == {"c": 3})
stop.set()
t.join(3)
check("follower stops", not t.is_alive())

resume = ti.Follower(path, (ino, 0), threading.Event())
it = iter(resume)
check("resume from saved offset on the same inode", json.loads(next(it)) == {"c": 3})
resume.stop.set()

print("threatintel: %d checks passed" % ok)
