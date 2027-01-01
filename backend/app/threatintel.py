"""Threat intel on flows (feature "threats", roadmap phase 4). Ported from the LANjäger ljsec analyzer.

The router exports flow records (MikroTik Traffic Flow, IPFIX/NetFlow v9) to goflow2 (compose profile `flows`),
which writes them as JSON lines. This module follows that file and flags LAN devices that behave like infected
machines:

  kind         severity  trigger
  c2           critical  destination in abuse.ch Feodo Tracker (botnet C2 servers)
  bad-network  high      destination in Spamhaus DROP (hijacked / criminal networks)
  smtp-out     high      direct TCP/25 to the internet (spam bot)
  worm-scan    high      >= worm_hosts_per_min internet hosts on SMB/RDP/SSH/Telnet/MSSQL/VNC in 60 s
  miner        medium    TCP to a stratum mining port
  fanout       low       >= fanout_hosts_per_min distinct internet TCP hosts in 60 s

Hits become normal Security findings (cve = "THREAT-<KIND>", one per device and kind), so they get the existing
isolate / quarantine / Wi-Fi-kick proposals, ntfy alerts with action buttons, and the change timeline.

Metadata only: addresses, ports and byte counts. No payload ever reaches NetOps, and the flow file is truncated
by the flow-rotate service so nothing is kept for later.
"""
import asyncio
import ipaddress
import json
import logging
import os
import tempfile
import threading
import time
from collections import OrderedDict, defaultdict

from . import settings

log = logging.getLogger("netops.threats")

DIR = settings.DATA_DIR / "threats"
FEEDS_DIR = DIR / "feeds"
POS_FILE = DIR / "position.json"

FLOWS_FILE = os.environ.get("THREAT_FLOWS_FILE", "/flows/flows.jsonl")
CLIENT_NETS = [c.strip() for c in os.environ.get("THREAT_CLIENT_NETS", "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12")
               .split(",") if c.strip()]
IGNORE_CLIENTS = {c.strip() for c in os.environ.get("THREAT_IGNORE_CLIENTS", "").split(",") if c.strip()}
# Only flows sent by these exporters count (goflow2's sampler_address). Blank = any: anyone on the LAN who can reach
# UDP 2055 could otherwise inject fake flows and raise findings against another device.
EXPORTERS = {c.strip() for c in os.environ.get("THREAT_EXPORTERS", "").split(",") if c.strip()}
FEED_HOURS = float(os.environ.get("THREAT_FEED_HOURS", "24"))
FLUSH_SECONDS = 30

LOCAL_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
              "127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32"]

RULES = {
    "smtp_ports": [25],
    # TCP only. Not 5555/7777: game servers and ADB use them.
    "stratum_ports": [3333, 3334, 4444, 14433, 14444, 45700],
    "worm_ports": [22, 23, 135, 139, 445, 1433, 3389, 5900],
    "worm_hosts_per_min": int(os.environ.get("THREAT_WORM_HOSTS_PER_MIN", "20")),
    "fanout_hosts_per_min": int(os.environ.get("THREAT_FANOUT_HOSTS_PER_MIN", "1500")),
}

# feed file -> (url, format, kind, severity). Keyless feeds only: the abuse.ch URLhaus/ThreatFox exports need an
# Auth-Key since 2026-10 and aren't wired in yet.
FEEDS = {
    "feodo.txt": ("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "lines", "c2", "critical"),
    "spamhaus-drop.txt": ("https://www.spamhaus.org/drop/drop_v4.json", "jsonl-cidr", "bad-network", "high"),
}

TITLES = {
    "c2": "Contact with a botnet C2 server",
    "bad-network": "Traffic to a criminal network (Spamhaus DROP)",
    "smtp-out": "Direct mail delivery to the internet",
    "worm-scan": "Scanning the internet on worm ports",
    "miner": "Crypto-mining pool connection",
    "fanout": "Unusually many internet connections",
}
ADVICE = {
    "c2": "The device talked to a known botnet command-and-control server. Treat it as infected: isolate it, then "
          "clean or reset it.",
    "bad-network": "The device sent traffic to a network Spamhaus lists as hijacked or run by criminals. Check what "
                   "runs on it.",
    "smtp-out": "Home devices send mail through a mail server, never directly on port 25. Direct delivery is "
                "typical for spam bots.",
    "worm-scan": "The device contacted many internet hosts on SMB/RDP/SSH/Telnet-style ports within a minute. "
                 "That is how worms spread.",
    "miner": "The device connected to a cryptocurrency mining pool port. Unless you mine on purpose, it may be "
             "running a hidden miner.",
    "fanout": "The device opened connections to an unusually high number of internet hosts in one minute "
              "(scanner, proxy or botnet).",
}

STATUS = {"feeds": {}, "flows_total": 0, "ignored_exporter": 0, "parse_errors": 0, "last_flow": None,
          "follower_error": None, "running": False}


# ---------------------------------------------------------------- feeds

def parse_feed(fmt: str, text: str) -> list[str]:
    if fmt == "lines":
        return [l.strip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    out = []
    for l in text.splitlines():
        try:
            cidr = json.loads(l).get("cidr")
        except (ValueError, AttributeError):
            continue
        if cidr:
            out.append(cidr)
    return out


async def refresh_feeds() -> dict:
    """Download each feed; a failed download keeps the old file (its age shows in status())."""
    import httpx
    FEEDS_DIR.mkdir(parents=True, exist_ok=True)
    result = {}
    async with httpx.AsyncClient(timeout=30, headers={"User-Agent": "netops-feeds/1"}, follow_redirects=True) as c:
        for name, (url, fmt, _, _) in FEEDS.items():
            try:
                r = await c.get(url)
                r.raise_for_status()
                entries = parse_feed(fmt, r.text[:5_000_000])
                if not entries:
                    raise ValueError("empty feed")
                fd, tmp = tempfile.mkstemp(dir=FEEDS_DIR)
                with os.fdopen(fd, "w") as f:
                    f.write("# %s\n%s\n" % (url, "\n".join(entries)))
                os.replace(tmp, FEEDS_DIR / name)
                result[name] = len(entries)
            except Exception as e:
                log.warning("threat feed %s failed (%s), keeping the old file", name, e)
                result[name] = "failed: %s" % e
    return result


class Nets:
    """IPv4 networks with a fast membership test (grouped per prefix length; feeds are a few thousand entries)."""

    def __init__(self, cidrs=()):
        self.by_len: dict[int, set[int]] = defaultdict(set)
        for c in cidrs:
            self.add(c)

    def add(self, cidr: str) -> bool:
        try:
            n = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            return False
        if n.version != 4:
            return False
        self.by_len[n.prefixlen].add(int(n.network_address))
        return True

    def __len__(self):
        return sum(len(s) for s in self.by_len.values())

    def __contains__(self, ip) -> bool:
        try:
            a = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return False
        for plen, nets in self.by_len.items():
            mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF if plen else 0
            if a & mask in nets:
                return True
        return False


def load_feeds(feeds_dir=None) -> dict:
    """feed name -> (Nets, mtime or None)."""
    feeds_dir = feeds_dir or FEEDS_DIR
    out = {}
    for name in FEEDS:
        path = os.path.join(feeds_dir, name)
        nets, mtime = Nets(), None
        if os.path.exists(path):
            mtime = os.path.getmtime(path)
            with open(path) as f:
                for line in f:
                    line = line.split("#", 1)[0].split(";", 1)[0].strip()
                    if line:
                        nets.add(line)
        out[name] = (nets, mtime)
    return out


# ---------------------------------------------------------------- analyzer

PROTO = {1: "ICMP", 6: "TCP", 17: "UDP"}


def proto_name(p) -> str:
    if isinstance(p, int):
        return PROTO.get(p, str(p))
    return str(p or "").upper()


class Analyzer:
    """Pure flow logic: one goflow2 record in, zero or more events out. No I/O."""

    def __init__(self, feeds: dict, clients=None, ignore=None, exporters=None, rules=None):
        self.feeds = feeds
        self.rules = rules or RULES
        self.clients = Nets(clients if clients is not None else CLIENT_NETS)
        self.ignore = set(ignore if ignore is not None else IGNORE_CLIENTS)
        self.exporters = set(exporters if exporters is not None else EXPORTERS)
        self.local = Nets(LOCAL_NETS)
        self.smtp = set(self.rules["smtp_ports"])
        self.stratum = set(self.rules["stratum_ports"])
        self.worm = set(self.rules["worm_ports"])
        self.window = defaultdict(lambda: {"worm": OrderedDict(), "fanout": OrderedDict()})
        self.flows_total = 0
        self.ignored_exporter = 0
        self.last_flow = None

    def feed_hit(self, ip):
        for name, (nets, _) in self.feeds.items():
            if ip in nets:
                return name
        return None

    def handle(self, rec: dict) -> list[dict]:
        src, dst = rec.get("src_addr"), rec.get("dst_addr")
        if not src or not dst:
            return []
        if self.exporters and rec.get("sampler_address") not in self.exporters:
            self.ignored_exporter += 1
            return []
        # Both directions are exported; only what a LAN device sends towards the internet is judged.
        if src not in self.clients or src in self.ignore or dst in self.local:
            return []
        now = (rec.get("time_received_ns") or time.time_ns()) / 1e9
        proto = proto_name(rec.get("proto"))
        dport = int(rec.get("dst_port") or 0)
        self.flows_total += 1
        self.last_flow = now
        out = []
        feed = self.feed_hit(dst)
        if feed:
            _, _, kind, sev = FEEDS[feed]
            out.append(_event(now, src, kind, sev, dst, "%s/%d to %s (listed in %s)" % (proto, dport, dst, feed)))
        if proto == "TCP" and dport in self.smtp:
            out.append(_event(now, src, "smtp-out", "high", dst, "direct mail delivery TCP/%d to %s" % (dport, dst)))
        if proto == "TCP" and dport in self.stratum:
            out.append(_event(now, src, "miner", "medium", dst, "TCP/%d to %s (stratum mining port)" % (dport, dst)))
        w = self.window[src]
        if proto == "TCP" and dport in self.worm:
            n = self.seen(w["worm"], dst, now, self.rules["worm_hosts_per_min"])
            if n >= self.rules["worm_hosts_per_min"]:
                out.append(_event(now, src, "worm-scan", "high", "tcp/%d" % dport,
                                  "%d internet hosts on worm ports in 60 s" % n))
        if proto == "TCP":
            n = self.seen(w["fanout"], dst, now, self.rules["fanout_hosts_per_min"])
            if n >= self.rules["fanout_hosts_per_min"]:
                out.append(_event(now, src, "fanout", "low", "tcp", "%d distinct internet hosts in 60 s" % n))
        return out

    @staticmethod
    def seen(window: OrderedDict, dst, now, threshold) -> int:
        """Records dst, returns distinct destinations in the last 60 s. Capped so a masscan can't grow it."""
        window[dst] = now
        window.move_to_end(dst)
        Analyzer.expire(window, now)
        while len(window) > max(2 * threshold, 100):
            window.popitem(last=False)
        return len(window)

    @staticmethod
    def expire(window: OrderedDict, now) -> None:
        while window and next(iter(window.values())) < now - 60:
            window.popitem(last=False)

    def prune(self, now) -> None:
        for c, w in list(self.window.items()):
            self.expire(w["worm"], now)
            self.expire(w["fanout"], now)
            if not w["worm"] and not w["fanout"]:
                del self.window[c]


def _event(now, client, kind, severity, target, evidence) -> dict:
    return {"ts": now, "client": client, "kind": kind, "severity": severity, "target": target, "evidence": evidence}


class Aggregator:
    """Folds events into one pending entry per (client, kind) between flushes."""

    def __init__(self):
        self.pending: dict[tuple, dict] = {}
        self.lock = threading.Lock()

    def add(self, events: list[dict]) -> None:
        with self.lock:
            for e in events:
                key = (e["client"], e["kind"])
                p = self.pending.get(key)
                if p:
                    p["count"] += 1
                    p["last"] = e["ts"]
                    p["evidence"] = e["evidence"]
                    if len(p["targets"]) < 10 and e["target"] not in p["targets"]:
                        p["targets"].append(e["target"])
                else:
                    self.pending[key] = {**e, "count": 1, "first": e["ts"], "last": e["ts"], "targets": [e["target"]]}

    def take(self) -> list[dict]:
        with self.lock:
            out, self.pending = list(self.pending.values()), {}
        return out


def to_findings(entries: list[dict], devices_by_ip: dict | None = None) -> list[dict]:
    """Aggregated events -> Security findings (one per device and kind)."""
    devices_by_ip = devices_by_ip or {}
    out = []
    for e in entries:
        dev = devices_by_ip.get(e["client"])
        out.append({
            "cve": "THREAT-%s" % e["kind"].upper(), "host": e["client"],
            "device": getattr(dev, "id", None), "device_name": getattr(dev, "name", None) or e["client"],
            "product": TITLES.get(e["kind"], e["kind"]), "score": None, "kev": False, "severity": e["severity"],
            "summary": "%s Last: %s." % (ADVICE.get(e["kind"], ""), e["evidence"]),
            "required_action": None, "confidence": "flow metadata", "sources": ["flows"],
            "references": ["https://feodotracker.abuse.ch/"] if e["kind"] == "c2" else
                          (["https://www.spamhaus.org/blocklists/do-not-route-or-peer/"] if e["kind"] == "bad-network" else []),
            "threat": {"kind": e["kind"], "targets": e["targets"], "hits": e["count"], "last_hit": e["last"]},
        })
    return out


# ---------------------------------------------------------------- following the flow file

class Follower:
    """Yields complete lines appended to path; reopens after rotation/truncation, waits while it's missing.
    Resumes at start=(inode, offset) when that's still the same file, else starts at the end."""

    def __init__(self, path, start=None, stop: threading.Event | None = None):
        self.path, self.start, self.stop = path, start, stop or threading.Event()
        self.ino, self.pos, self.error = None, None, None

    def __iter__(self):
        f, buf, first = None, b"", True
        while not self.stop.is_set():
            if f is None:
                try:
                    f = open(self.path, "rb")
                    st = os.fstat(f.fileno())
                except OSError as e:
                    self.error = None if isinstance(e, FileNotFoundError) else "%s: %s" % (self.path, e.strerror or e)
                    self.stop.wait(2)
                    continue
                self.ino, self.error = st.st_ino, None
                if first:
                    first = False
                    if self.start and self.start[0] == st.st_ino and 0 <= self.start[1] <= st.st_size:
                        f.seek(self.start[1])
                    else:
                        f.seek(0, os.SEEK_END)
                self.pos = f.tell()
            chunk = f.readline()
            if chunk:
                buf += chunk
                if buf.endswith(b"\n"):  # a partial line at EOF waits for the writer to finish it
                    line, buf = buf, b""
                    self.pos = f.tell()
                    yield line.decode("utf-8", "replace")
                continue
            try:
                st = os.stat(self.path)
                rotated = st.st_ino != self.ino or st.st_size < f.tell()
            except OSError:
                rotated = True
            if rotated:
                f.close()
                f, buf = None, b""
                continue
            self.stop.wait(0.5)
        if f:
            f.close()


def _load_pos():
    try:
        d = json.loads(POS_FILE.read_text())
        return (d["inode"], d["offset"])
    except (OSError, ValueError, KeyError):
        return None


def _save_pos(ino, pos):
    if ino is None:
        return
    DIR.mkdir(parents=True, exist_ok=True)
    tmp = POS_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"inode": ino, "offset": pos}))
    tmp.replace(POS_FILE)


_state: dict = {"thread": None, "stop": None, "analyzer": None, "agg": Aggregator()}


def _follow_loop(analyzer: Analyzer, agg: Aggregator, stop: threading.Event) -> None:
    fol = Follower(FLOWS_FILE, _load_pos(), stop)
    last_save = last_prune = time.time()
    _state["follower"] = fol
    for line in fol:
        line = line.strip("\x00 \r\n")
        if not line:
            continue
        try:
            events = analyzer.handle(json.loads(line))
        except (ValueError, TypeError, AttributeError):
            STATUS["parse_errors"] += 1
            continue
        if events:
            agg.add(events)
        now = time.time()
        if now - last_save > 60:
            _save_pos(fol.ino, fol.pos)
            last_save = now
        if now - last_prune > 60:
            analyzer.prune(now)
            last_prune = now
    _save_pos(fol.ino, fol.pos)


def effective_exporters() -> set[str]:
    """THREAT_EXPORTERS, or else the MikroTik routers in the inventory. Empty only when neither is known."""
    if EXPORTERS:
        return set(EXPORTERS)
    try:
        from . import inventory
        return {d.host for d in inventory.load() if d.type == "mikrotik" and d.host}
    except Exception:
        return set()


def _start() -> None:
    if _state["thread"] and _state["thread"].is_alive():
        return
    stop = threading.Event()
    analyzer = Analyzer(load_feeds(), exporters=effective_exporters())
    _state.update(stop=stop, analyzer=analyzer)
    t = threading.Thread(target=_follow_loop, args=(analyzer, _state["agg"], stop), name="threat-flows", daemon=True)
    _state["thread"] = t
    t.start()
    STATUS["running"] = True
    log.info("threat intel: following %s", FLOWS_FILE)


def _stop() -> None:
    if _state["stop"]:
        _state["stop"].set()
    _state["thread"] = None
    STATUS["running"] = False


def _devices_by_ip() -> dict:
    from . import inventory
    return {d.host: d for d in inventory.load()}


async def flush() -> list[dict]:
    """Pending hits -> findings. New ones (and ones that come back after being resolved) are announced."""
    from . import security
    entries = _state["agg"].take()
    if not entries:
        return []
    found = to_findings(entries, _devices_by_ip())
    before = security.load()
    fresh = await security.upsert(found)
    # A resolved threat that shows up again is open again, and announced again.
    findings, reopened = security.load(), []
    for f in found:
        key = "%s@%s" % (f["cve"], f["host"])
        old = before.get(key)
        cur = findings.get(key)
        if old and cur and old.get("status") == "resolved":
            cur["status"] = "open"
            cur.setdefault("history", []).append({"time": time.time(), "action": "reopen", "by": "flows",
                                                  "result": "seen again: %s" % f["summary"][-120:]})
            reopened.append(cur)
    if reopened:
        security.save(findings)
    await security.announce(fresh + reopened)
    return fresh + reopened


def status() -> dict:
    a = _state.get("analyzer")
    fol = _state.get("follower")
    feeds = {}
    for name, (nets, mtime) in (a.feeds if a else load_feeds()).items():
        feeds[name] = {"entries": len(nets), "age_hours": round((time.time() - mtime) / 3600, 1) if mtime else None,
                       "kind": FEEDS[name][2]}
    exporters = sorted(a.exporters) if a else sorted(effective_exporters())
    warnings = []
    if not exporters:
        warnings.append("Any device can send flows: set THREAT_EXPORTERS to the router's IP.")
    if a and a.ignored_exporter:
        warnings.append("%d flows from unknown exporters were dropped." % a.ignored_exporter)
    return {"running": bool(_state["thread"] and _state["thread"].is_alive()), "flows_file": FLOWS_FILE,
            "warnings": warnings,
            "flows_total": a.flows_total if a else 0, "ignored_exporter": a.ignored_exporter if a else 0,
            "last_flow": a.last_flow if a else None, "parse_errors": STATUS["parse_errors"],
            "follower_error": fol.error if fol else None, "clients": CLIENT_NETS,
            "exporters": exporters, "feeds": feeds}


async def scheduler() -> None:
    """Follows the flow file while the feature is on, flushes hits every 30 s, refreshes feeds daily."""
    from . import features
    next_feeds = 0.0
    while True:
        try:
            if features.enabled("threats"):
                if time.time() >= next_feeds:
                    res = await refresh_feeds()
                    ok = all(isinstance(v, int) for v in res.values())
                    # retry in 10 minutes after a failure (cold boot with the uplink up late), else once a day
                    next_feeds = time.time() + (FEED_HOURS * 3600 if ok else 600)
                    if _state.get("analyzer"):
                        _state["analyzer"].feeds = load_feeds()
                _start()
                await flush()
            elif _state["thread"]:
                _stop()
        except Exception:
            log.exception("threat intel round failed")
        await asyncio.sleep(FLUSH_SECONDS)
