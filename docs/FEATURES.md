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

## Discovery & classification (phase 2)

Devices → **Discovered** lists every device seen on the LAN, managed or not. Each one shows a vendor, a category
(phone, tablet, computer, server, NAS, TV / streaming, speaker, camera, printer, network gear, smart home, IoT,
game console, wearable), a confidence and the reasons behind it. You can set the category by hand; that wins.

- **Sources.** The sources, merged per MAC (or per IP when the MAC isn't known):
  - the network map (DHCP leases via mktxp, the router's ARP and bridge tables, the inventory)
  - the last nmap scan's open ports
  - the passive agent's mDNS and UPnP data (below)
- **Vendor.** The full Wireshark `manuf` database (about 59,000 prefixes, including /28 and /36 blocks), downloaded
  to `data/oui/manuf` and refreshed every 30 days. Without it a small built-in table is used. Randomized
  ("private") MACs have no vendor; they are labelled as such.
- **Classification.** Rules in `backend/app/classify.py` vote for a category:
  - mDNS service types and TXT models, e.g. an Apple TV or HomePod model, Google Cast, IPP
  - UPnP device types and servers, e.g. a Sonos zone player, Roku, webOS, Synology
  - ports, e.g. 62078 iPhone, 9100 printer, 554 camera
  - host names
  - the vendor, which counts for little on its own

  **high** needs strong evidence well ahead of the runner-up; **low** usually means a vendor or a name alone.
- **New-device alerts.** A MAC that was never seen before pushes one ntfy alert with the guess and why. The
  first run only records a baseline. At most 5 alerts go out per refresh. Turn them off with
  `DISCOVERY_NEW_DEVICE_ALERTS=false`. Phones that rotate their private MAC can show up again as new.
- **The agent.** mDNS and UPnP are multicast, which doesn't reach Docker's bridge network, so a small agent runs
  with host networking: `docker compose --profile discovery up -d`. It is the backend image running
  `python -m app.sniffer`, non-root, with a read-only filesystem and no capabilities.
  - Every `DISCOVERY_INTERVAL` seconds it asks for mDNS services and sends an SSDP search.
  - It listens to announcements all the time and writes `data/discovery/passive.json`.
  - It only records private IPv4 senders.
  - It fetches a UPnP description only from the device that announced it, over plain HTTP, with no
    redirects, at most 64 KB and no DTDs.
  - Set `DISCOVERY_IFACE_IP` to the LAN address if the host's default route isn't the LAN.
  - Create `data/discovery` owned by uid 10001 before the first start (`sudo install -d -o 10001 -g 10001
    data/discovery`). Otherwise Docker creates it as root and the agent can't write.
- **API.**
  - `GET /api/discovery/devices`
  - `POST /api/discovery/refresh`
  - `POST /api/discovery/oui/refresh`
  - `PUT /api/discovery/devices/{mac}/category` with `{"category": "tv"}`, or `null` for automatic

## Web shell and configuration management (phase 3)

Both use the device's `ssh:` settings (`user`, `port`, `key_vault` = an ssh-key secret in the vault) and only
connect to hosts whose **SSH host key is pinned** (device page → SSH host key: read it, compare the fingerprint
with the device's own, pin it; the backend scans again and stores it only if it still matches). No
trust-on-first-use.

```yaml
  - id: router
    type: mikrotik
    host: 192.168.1.1
    ssh: {user: netops-admin, key_vault: router-admin-key}
    shell: true            # web shell for admins
    ansible: true          # or {groups: [extra_group], vars: {...}}
```

**Web shell** (`/devices/<id>/shell`): xterm.js ⇄ WebSocket ⇄ asyncssh in the backend. Admins only; a one-time
ticket (30 s) bound to the session, Origin must match the host, every start/end/refusal in the audit log, idle
(`SHELL_IDLE_MINUTES`, 15) and maximum (`SHELL_MAX_MINUTES`, 120) session time.

**Configuration management** (`/config`, feature `config`): Ansible runs in its own container (compose profile
`ansible`, image `netops-ansible`, signed like the others). The backend never runs Ansible or Docker: it validates a
job, adds the credentials from the vault and hands it to the runner over a unix socket
(`data/ansible/sock/runner.sock`). Keys and known_hosts exist only in a per-job tmpfs directory that is deleted
afterwards. Inventory: devices with an `ansible:` key, grouped by `type` plus `ansible.groups`. Playbooks in
`ansible/playbooks/`: `ping`, `mikrotik_baseline` (identity, NTP, DNS, insecure services off, strong SSH, neighbour
discovery list; reads the state, plans the commands, writes only outside check mode), `linux_baseline`
(timezone, chrony, unattended upgrades, validated sshd hardening). Site values: `config/ansible-vars.yml`
(example in `config/ansible-vars.example.yml`).

- A **check** (`--check --diff`) changes nothing and shows per host what would change.
- An **apply** needs `ANSIBLE_APPLY=true` (backend and runner), a finished check of the same playbook by the same
  session at most 15 minutes old, the playbook name typed to confirm, and only targets hosts that check reached and
  found changes on. Every apply is followed by a new check; a failed apply sends an alert.

Setup on the host: `sudo install -d -o 10001 -g 10001 data/ansible/sock data/ansible/runs`, add `ansible` to
`COMPOSE_PROFILES`, copy and edit `config/ansible-vars.yml`, then `host/netops-update.sh`. The SSH user needs write
rights on the device for applies (the backup user is read-only on purpose).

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
