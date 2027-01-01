# Added features

Everything NetOps does is a **toggleable feature** managed from one place in the main UI — the **Features**
page (`/features`). Each feature has an on/off switch (persisted in `data/features.json`, effective without a
restart: schedulers check their flag each round and the honeypot's listeners start/stop on toggle). There are
no standalone UIs: where a feature ships its own prebuilt web UI (AdGuard, Grafana), it's **linked from its
card on the Features page**, and its data is pulled into the main UI.

The health/latency feature also reports **availability, MTTR, MTBF and p5/p50/p95 latency** per device
(device page → Reliability tab): downtime is tracked as incidents by the health watcher, and the latency
percentiles come from Prometheus.

These extend the core (health, backups, alerts, metrics, security scanning) toward the "single hardened
box that watches the home network" goal. All of them reuse the existing patterns: findings/alerts go to
ntfy, credentials come from the vault, state is small JSON under `data/`, and acting on anything needs an
admin session plus the `X-NetOps` header.

| # | Feature | Page | Backend | Enable |
|---|---------|------|---------|--------|
| 1 | DNS filtering + per-device query log | DNS | `dns.py` | optional `adguard` container (`--profile dns`) |
| 3 | TLS certificate watch | Posture | `certs.py` | automatic (any device with an https/tls check) |
| 4 | Firmware / OS end-of-life | Posture | `lifecycle.py` | set `eol_product` / `eol_cycle` in a device's facts |
| 6 | Internet exposure (port forwards, UPnP) | Posture | `exposure.py` | automatic (reads the MikroTik) |
| 8 | Honeypot / canary | Posture | `honeypot.py` | `HONEYPOT_ENABLED=true` (default) |
| 5 | Default-password audit | Posture | `credcheck.py` | `CREDCHECK_ENABLED=true` + confirm per run |
| 10 | Change timeline | Timeline, per device | `timeline.py` | automatic |
| 9 | Weekly report | Dashboard card | `report.py` | automatic; `REPORT_DAY` / `REPORT_TIME` |
| 2 | Isolate / DNS-block remediation | Security actions | `remediation.py` | automatic (dry-run honours `SECURITY_DRY_RUN`) |
| 12 | Family view | Family view | `features_api.py` | automatic |
| — | Threat intel on flows | Security | `threatintel.py` | `THREATS_ENABLED=true` + `docker compose --profile flows up -d` |

## 1 · DNS filtering
AdGuard Home becomes the LAN resolver (ad/tracker/malware block lists) and keeps a per-client query log.
NetOps reads its API and maps each client IP to a device. Start it with `docker compose --profile dns up -d`,
finish its first-run setup at `http://<host>:3000`, put the admin login in `.env`
(`ADGUARD_USER`/`ADGUARD_PASSWORD`), and point your DHCP's DNS at the box. The query log is the input for
botnet detection (phase 4): a device querying a domain on a malware list is a finding on its own.

## 3 · Certificates
For every device with an `https`/`tls` check NetOps completes a TLS handshake, reads the certificate with
`cryptography`, and warns `CERT_WARN_DAYS` (21) before expiry, on obsolete TLS (1.0/1.1), and when a
certificate changes. Nothing leaves the box.

## 4 · End-of-life
Looks up only the product *names* in your inventory against endoflife.date (cached a week), then maps the
result to each device's version. EOL devices get no more security updates and are the usual botnet recruits,
so they raise an alert.

## 6 · Internet exposure
Reads the MikroTik's own config — port forwards, UPnP state, every UPnP mapping a device opened itself, and
WAN-facing input rules. A device opening its own hole via UPnP is the dangerous case and alerts immediately.

## 8 · Honeypot
Listens on Telnet/SMB/RDP/ADB ports the appliance doesn't really offer. Anything on the LAN that connects is
misconfigured or hostile, so it's logged and the first hit per source alerts. The listeners never offer a
usable service. (The ports are internal by default; publish them in compose to make the canary reachable
across the LAN.)

## 5 · Default-password audit
A defensive posture check for your own LAN: tries a short list of *documented* factory logins (admin/admin,
root/root, …) over SSH, Telnet and HTTP Basic and reports which devices still accept them — the Mirai vector.
It changes nothing. Guard rails: off unless `CREDCHECK_ENABLED=true`, a confirm flag per run, private
(RFC1918) targets only, a hard cap, short timeouts, one probe per credential, stop at the first hit per host,
and every run in the audit log.

## 10 · Timeline
Merges events NetOps already records — config backups (with diffstat), findings and their actions,
certificate changes, exposure, end-of-life and honeypot hits — into one list, network-wide and per device.

## 9 · Weekly report
A digest (open findings, actions applied, new devices, down/backup-failing, certs expiring, EOL, honeypot,
exposure, and the OpenSCAP compliance score if the host playbook wrote one), pushed to ntfy weekly and shown
on the dashboard.

## 2 · Isolate / DNS-block
Two remediation actions beside the existing quarantine: **isolate** a device from the rest of the LAN while
keeping its internet access (a MikroTik address-list used by forward-drop rules, the gateway excepted) — the
right response to a suspect IoT device — and **block a domain** network-wide via AdGuard. Both honour
`SECURITY_DRY_RUN`.

## 12 · Family view
A plain, read-only "is everything OK?" page: a green/amber banner, how many devices are online, and a tile
per device. No technical detail.

## Threat intel on flows (phase 4)
The router exports flow records (who talked to whom, on which port, how many bytes) to a small collector
(`goflow2`). NetOps follows that stream and flags LAN devices that behave like infected machines. Every rule
looks only at traffic a LAN device sends to the internet:

| Kind | Severity | Fires when a LAN device |
|------|----------|-------------------------|
| `c2` | critical | contacts a server on the abuse.ch Feodo Tracker list (botnet command and control) |
| `bad-network` | high | sends traffic to a network on Spamhaus DROP (hijacked or criminal networks) |
| `smtp-out` | high | connects directly to TCP port 25 on the internet (typical spam bot) |
| `worm-scan` | high | contacts 20 or more internet hosts on SMB, RDP, SSH, Telnet, MSSQL or VNC within 60 seconds |
| `miner` | medium | opens TCP to a cryptocurrency mining pool (stratum) port |
| `fanout` | low | contacts 1500 or more distinct internet hosts within 60 seconds |

Hits become normal Security findings with the CVE field set to `THREAT-<KIND>` (for example `THREAT-C2`), one
per device and kind. Repeats update the same finding. A resolved finding that shows up again is reopened and
announced again. Findings get the existing actions (isolate, quarantine, Wi-Fi kick) and ntfy alerts with
buttons.

**Privacy:** metadata only: addresses, ports, protocol and byte counts. No payload is ever captured. The flow
file is truncated once it grows past 100 MB (the `flow-rotate` service checks every five minutes), so nothing
is kept for later.

**Setup**

1. Start the collector: `docker compose --profile flows up -d`. This runs `goflow2` (UDP 2055) and `flow-rotate`.
2. Turn the feature on: the **Features** page, or `THREATS_ENABLED=true` in `.env`.
3. In `.env`:
   - `THREAT_CLIENT_NETS`: your LAN ranges, comma separated (default `192.168.0.0/16,10.0.0.0/8,172.16.0.0/12`).
     Only devices in these ranges are judged.
   - `THREAT_EXPORTERS`: the router's IP, for example `192.168.88.1`. Only flows sent by these exporters are
     used. Left blank, NetOps trusts the MikroTik routers in your inventory. If there are none either, any LAN
     device that can reach UDP 2055 could send fake flows and raise findings against another device, and the
     Security page warns about it.
   - `THREAT_WORM_HOSTS_PER_MIN` (default 20), `THREAT_FANOUT_HOSTS_PER_MIN` (default 1500): rule thresholds.
   - `THREAT_FEED_HOURS` (default 24): how often the feeds are downloaded.
   - `THREAT_IGNORE_CLIENTS` (optional): comma-separated addresses that are never judged, for example a
     scanner you run on purpose.
4. Configure the router (below).

**MikroTik (RouterOS 7).** These commands change the router. Review them first. Replace `192.168.88.10` with
the NetOps host's address, and `bridge` with your LAN bridge if it has another name.

```
/ip traffic-flow set enabled=yes interfaces=bridge active-flow-timeout=1m inactive-flow-timeout=15s
/ip traffic-flow target add dst-address=192.168.88.10 port=2055 version=ipfix
```

Export on the LAN bridge, not the WAN. On the LAN side, flow records still carry each device's own address,
because NAT has not happened yet. On the WAN side every flow carries the router's public address, so nothing
could be traced to a device.

To undo:

```
/ip traffic-flow set enabled=no
/ip traffic-flow target remove [find dst-address=192.168.88.10]
```

**Other routers:** anything that sends NetFlow v9 or IPFIX works. Point it at the NetOps host on UDP 2055 and
put that router's address in `THREAT_EXPORTERS`.

**Feeds:** Feodo Tracker and Spamhaus DROP need no key. NetOps downloads them once a day into `data/threats/feeds`
and keeps the old copy if a download fails. The abuse.ch URLhaus and ThreatFox exports need a free Auth-Key since
October 2026 and are not supported yet (planned, see the [roadmap](ROADMAP.md)). The status (feeds and their age,
flows seen, last flow) is at `GET /api/security/threats`.

Tests: `backend/tests/test_threatintel.py` (38 checks, pure logic, no network). Run with
`docker compose exec -T backend python - < backend/tests/test_threatintel.py`.

## Network map (phase 2)
An interactive topology on the Map page: **router → physical port → device**, with an Internet node.
Built, most-authoritative first, from the inventory, the MikroTik's DHCP leases (via mktxp in Prometheus,
no vault needed) and — when the vault is unlocked — the router's bridge-host and ARP tables, which give
the physical port each device sits on. Unknown devices (a lease with no inventory entry) are flagged,
with a best-effort vendor from the MAC OUI. Drawn with ECharts' graph series (what netjsongraph.js wraps,
so no new dependency); click a known device to open it. Rebuilds on a timer and on demand.

**Traffic layer** — a second view on the Map page (*Physical* / *Traffic* switch): who talks to whom, aggregated from the router's connection tracking (`/ip firewall connection`). Device→device edges for internal chatter, device→Internet for external, arrows for direction and thickness by bytes, plus a "top talkers to the internet" table with each device's heaviest destinations. IPv4 LAN only; IPv6 flows are skipped.

## RF optimizer (Wi-Fi)

**Phase 1 (live now)** — a read-only **Wi-Fi** page that reads the MikroTik's wifiwave2 state over the
existing vault-gated SSH and shows it plainly: each radio's band, channel, width, DFS state, tx-power and
client count; and every associated client with its band, PHY generation (Wi-Fi 4/5/6), signal (as a bar),
Tx/Rx PHY rate and automatically-flagged issues — *5 GHz-capable but sitting on 2.4 GHz*, *weak signal*,
*legacy (airtime-expensive) device*, *low PHY rate for its signal*. Band-level findings (2.4 GHz running
40 MHz, 5 GHz on a DFS channel, clients that belong on 5 GHz) and a 0–100 health score sit on top. No
router writes — opt-in, off by default, gated on the vault being unlocked.

**Visuals (live now)** — a neighbour scan (`Scan neighbours`; briefly hops each radio across channels)
discovers the surrounding networks and feeds three named chart pairs: a WiFi-analyzer **spectrum** view
(one hump per network, centred on its channel, as wide as its width, taller = stronger, yours bold), a
**networks-per-channel** occupancy bar chart, and the planner's congestion ranking (below).

**Phase 2 — channel planner (live now)** — for each band the page ranks the channels this router could
use and recommends the clearest. The cost model is a signal-weighted spectral overlap against the scanned
neighbours (a strong near network on an overlapping channel costs more than a weak distant one), with a
preference for non-DFS 5 GHz. Each band shows *current → recommended*, a plain-English reason, and a
congestion bar chart (recommended in green, current outlined). Applying is still a manual step — the page
prints the exact `ssh mikrotik '…'` command and its rollback — because the dashboard can't write Wi-Fi
settings itself yet.

**Planned:** Prometheus export + Grafana trends + alerts, one-click apply through the remediation
approval/dry-run/rollback path, and a band-steering advisor with before/after simulation.
